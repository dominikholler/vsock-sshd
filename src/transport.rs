use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, Stdin, Stdout};

/// Duplex async transport over stdin/stdout (inetd / `sshd -i` model).
///
/// On Linux with systemd (`StandardInput=socket`, `StandardOutput=socket`
/// on a `ListenStream=vsock::22` socket unit), fd 0 and fd 1 refer to the same
/// connected `AF_VSOCK` socket. Detecting `S_ISSOCK` and wrapping fd 0 in
/// `AsyncFd` avoids blocking threadpool reads and supports proper TCP/VSOCK
/// half-close (`shutdown(SHUT_WR)`).
///
/// On Windows (`sshd -i` mode) or Unix pipes, this wraps Tokio's stdin/stdout.
pub enum StdioTransport {
    #[cfg(unix)]
    UnixSocket(unix_socket::AsyncSocketFd),
    Pipes {
        stdin: Stdin,
        stdout: Stdout,
    },
}

impl StdioTransport {
    pub fn from_stdio() -> io::Result<Self> {
        #[cfg(unix)]
        {
            if let Some(sock) = unix_socket::try_from_stdin_socket()? {
                return Ok(Self::UnixSocket(sock));
            }
        }

        Ok(Self::Pipes {
            stdin: tokio::io::stdin(),
            stdout: tokio::io::stdout(),
        })
    }
}

impl AsyncRead for StdioTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::UnixSocket(sock) => Pin::new(sock).poll_read(cx, buf),
            Self::Pipes { stdin, .. } => Pin::new(stdin).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for StdioTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            #[cfg(unix)]
            Self::UnixSocket(sock) => Pin::new(sock).poll_write(cx, data),
            Self::Pipes { stdout, .. } => Pin::new(stdout).poll_write(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::UnixSocket(sock) => Pin::new(sock).poll_flush(cx),
            Self::Pipes { stdout, .. } => Pin::new(stdout).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::UnixSocket(sock) => Pin::new(sock).poll_shutdown(cx),
            Self::Pipes { stdout, .. } => Pin::new(stdout).poll_shutdown(cx),
        }
    }
}

#[cfg(unix)]
mod unix_socket {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    pub struct AsyncSocketFd {
        inner: AsyncFd<OwnedFd>,
    }

    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Maximum consecutive `EINTR` retries within a single `poll_read`/`poll_write`
    /// call before yielding back to Tokio so sibling tasks and cancellation progress.
    const MAX_EINTR_PER_POLL: usize = 16;

    enum NonblockingAttempt<T> {
        Ready(T),
        WouldBlock,
        InterruptedYield,
    }

    /// Retry `op` on `EINTR` up to [`MAX_EINTR_PER_POLL`] times; return `WouldBlock`
    /// so callers can clear readiness, or `InterruptedYield` to yield and resume.
    fn retry_nonblocking<T>(
        mut op: impl FnMut() -> io::Result<T>,
    ) -> io::Result<NonblockingAttempt<T>> {
        let mut interrupted = 0usize;
        loop {
            match op() {
                Ok(val) => return Ok(NonblockingAttempt::Ready(val)),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted >= MAX_EINTR_PER_POLL {
                        return Ok(NonblockingAttempt::InterruptedYield);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(NonblockingAttempt::WouldBlock);
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn recv_raw(fd: RawFd, dst: &mut [u8]) -> io::Result<usize> {
        let res = unsafe { libc::recv(fd, dst.as_mut_ptr().cast(), dst.len(), 0) };
        if res >= 0 {
            Ok(res as usize)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn send_raw(fd: RawFd, data: &[u8]) -> io::Result<usize> {
        let res = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
        if res >= 0 {
            Ok(res as usize)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    impl AsyncSocketFd {
        fn from_owned_fd(owned: OwnedFd) -> io::Result<Self> {
            set_nonblocking(owned.as_raw_fd())?;
            Ok(Self {
                inner: unsafe { AsyncFd::register(owned)? },
            })
        }

        fn poll_read_with(
            &self,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
            mut recv_fn: impl FnMut(RawFd, &mut [u8]) -> io::Result<usize>,
        ) -> Poll<io::Result<()>> {
            loop {
                let mut guard = match self.inner.poll_read_ready(cx) {
                    Poll::Ready(Ok(g)) => g,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };

                let dst = buf.initialize_unfilled();
                match retry_nonblocking(|| recv_fn(self.inner.as_raw_fd(), dst)) {
                    Ok(NonblockingAttempt::Ready(n)) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Ok(NonblockingAttempt::WouldBlock) => guard.clear_ready(),
                    Ok(NonblockingAttempt::InterruptedYield) => {
                        // Preserve readiness so the woken task immediately resumes on the next poll.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }

        fn poll_write_with(
            &self,
            cx: &mut Context<'_>,
            data: &[u8],
            mut send_fn: impl FnMut(RawFd, &[u8]) -> io::Result<usize>,
        ) -> Poll<io::Result<usize>> {
            loop {
                let mut guard = match self.inner.poll_write_ready(cx) {
                    Poll::Ready(Ok(g)) => g,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };

                match retry_nonblocking(|| send_fn(self.inner.as_raw_fd(), data)) {
                    Ok(NonblockingAttempt::Ready(n)) => return Poll::Ready(Ok(n)),
                    Ok(NonblockingAttempt::WouldBlock) => guard.clear_ready(),
                    Ok(NonblockingAttempt::InterruptedYield) => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
    }

    /// Detect if fd 0 is an inherited socket (e.g. systemd `AF_VSOCK` socket
    /// activation) and duplicate it into a non-blocking `AsyncFd`.
    pub fn try_from_stdin_socket() -> io::Result<Option<AsyncSocketFd>> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(libc::STDIN_FILENO, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Ok(None);
        }

        // Duplicate with CLOEXEC so spawned child processes never inherit the
        // raw SSH transport socket.
        let dup_fd: RawFd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        AsyncSocketFd::from_owned_fd(owned).map(Some)
    }

    impl AsyncRead for AsyncSocketFd {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_read_with(cx, buf, recv_raw)
        }
    }

    impl AsyncWrite for AsyncSocketFd {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_with(cx, data, send_raw)
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let res = unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR) };
            if res == 0 {
                Poll::Ready(Ok(()))
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOTCONN) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(err))
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::future::poll_fn;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use super::*;

        #[tokio::test]
        async fn poll_read_retries_after_eintr_without_clearing_readiness() {
            let (sock_a, mut sock_b) = UnixStream::pair().unwrap();
            sock_b.write_all(b"hello").unwrap();

            let async_sock = AsyncSocketFd::from_owned_fd(OwnedFd::from(sock_a)).unwrap();
            let mut raw_buf = [0u8; 16];
            let mut read_buf = ReadBuf::new(&mut raw_buf);
            let mut calls = 0usize;

            poll_fn(|cx| {
                async_sock.poll_read_with(cx, &mut read_buf, |fd, dst| {
                    calls += 1;
                    if calls <= 2 {
                        return Err(io::Error::from(io::ErrorKind::Interrupted));
                    }
                    recv_raw(fd, dst)
                })
            })
            .await
            .unwrap();

            assert_eq!(calls, 3);
            assert_eq!(read_buf.filled(), b"hello");
        }

        #[tokio::test]
        async fn poll_write_retries_after_eintr_and_preserves_partial_write() {
            let (sock_a, mut sock_b) = UnixStream::pair().unwrap();
            let async_sock = AsyncSocketFd::from_owned_fd(OwnedFd::from(sock_a)).unwrap();
            let mut calls = 0usize;

            let written = poll_fn(|cx| {
                async_sock.poll_write_with(cx, b"abcdef", |fd, data| {
                    calls += 1;
                    if calls == 1 {
                        return Err(io::Error::from(io::ErrorKind::Interrupted));
                    }
                    send_raw(fd, &data[..data.len().min(2)])
                })
            })
            .await
            .unwrap();

            assert_eq!(calls, 2);
            assert_eq!(written, 2);

            let mut received = [0u8; 2];
            sock_b.read_exact(&mut received).unwrap();
            assert_eq!(&received, b"ab");
        }

        #[tokio::test]
        async fn poll_read_and_write_yield_after_eintr_limit_and_resume() {
            let (sock_a, mut sock_b) = UnixStream::pair().unwrap();
            sock_b.write_all(b"hi").unwrap();
            let async_sock = AsyncSocketFd::from_owned_fd(OwnedFd::from(sock_a)).unwrap();

            let mut raw_buf = [0u8; 8];
            let mut read_buf = ReadBuf::new(&mut raw_buf);
            let mut read_calls = 0usize;
            let read_yielded = std::cell::Cell::new(false);

            let (read_res, ()) = tokio::join!(
                poll_fn(|cx| {
                    let poll = async_sock.poll_read_with(cx, &mut read_buf, |fd, dst| {
                        read_calls += 1;
                        if read_calls <= MAX_EINTR_PER_POLL {
                            return Err(io::Error::from(io::ErrorKind::Interrupted));
                        }
                        recv_raw(fd, dst)
                    });
                    if poll.is_pending() && read_calls == MAX_EINTR_PER_POLL {
                        read_yielded.set(true);
                    }
                    poll
                }),
                async {
                    while !read_yielded.get() {
                        tokio::task::yield_now().await;
                    }
                }
            );
            read_res.unwrap();
            assert!(read_yielded.get());
            assert_eq!(read_calls, MAX_EINTR_PER_POLL + 1);
            assert_eq!(read_buf.filled(), b"hi");

            let mut write_calls = 0usize;
            let write_yielded = std::cell::Cell::new(false);

            let (write_res, ()) = tokio::join!(
                poll_fn(|cx| {
                    let poll = async_sock.poll_write_with(cx, b"ok", |fd, data| {
                        write_calls += 1;
                        if write_calls <= MAX_EINTR_PER_POLL {
                            return Err(io::Error::from(io::ErrorKind::Interrupted));
                        }
                        send_raw(fd, data)
                    });
                    if poll.is_pending() && write_calls == MAX_EINTR_PER_POLL {
                        write_yielded.set(true);
                    }
                    poll
                }),
                async {
                    while !write_yielded.get() {
                        tokio::task::yield_now().await;
                    }
                }
            );
            assert_eq!(write_res.unwrap(), 2);
            assert!(write_yielded.get());
            assert_eq!(write_calls, MAX_EINTR_PER_POLL + 1);

            let mut received = [0u8; 2];
            sock_b.read_exact(&mut received).unwrap();
            assert_eq!(&received, b"ok");
        }

        #[tokio::test]
        async fn poll_read_and_write_propagate_non_retryable_errors() {
            let (sock_a, mut sock_b) = UnixStream::pair().unwrap();
            // Make sock_a readable so poll_read_ready yields a guard and invokes recv_fn.
            sock_b.write_all(b"x").unwrap();
            let async_sock = AsyncSocketFd::from_owned_fd(OwnedFd::from(sock_a)).unwrap();

            let mut raw_buf = [0u8; 8];
            let mut read_buf = ReadBuf::new(&mut raw_buf);
            let mut read_calls = 0usize;
            let read_err = poll_fn(|cx| {
                async_sock.poll_read_with(cx, &mut read_buf, |_fd, _dst| {
                    read_calls += 1;
                    Err(io::Error::from(io::ErrorKind::ConnectionReset))
                })
            })
            .await
            .unwrap_err();
            assert_eq!(read_calls, 1);
            assert_eq!(read_err.kind(), io::ErrorKind::ConnectionReset);

            let mut write_calls = 0usize;
            let write_err = poll_fn(|cx| {
                async_sock.poll_write_with(cx, b"x", |_fd, _data| {
                    write_calls += 1;
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                })
            })
            .await
            .unwrap_err();
            assert_eq!(write_calls, 1);
            assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);
        }

        #[tokio::test]
        async fn async_read_and_write_resume_after_wouldblock() {
            let (sock_a, sock_b) = UnixStream::pair().unwrap();
            sock_b.set_nonblocking(true).unwrap();

            let mut client = AsyncSocketFd::from_owned_fd(OwnedFd::from(sock_a)).unwrap();
            let mut peer = tokio::net::UnixStream::from_std(sock_b).unwrap();

            // Prime read readiness with 1 byte so the following read keeps readiness
            // armed, hits real EAGAIN/WouldBlock, clears readiness, and resumes.
            peer.write_all(b"a").await.unwrap();
            let mut first = [0u8; 1];
            client.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"a");

            let read_task = async {
                let mut got = [0u8; 4];
                client.read_exact(&mut got).await.unwrap();
                got
            };
            let peer_write_task = async {
                tokio::task::yield_now().await;
                peer.write_all(b"pong").await.unwrap();
            };
            let (got, ()) = tokio::join!(read_task, peer_write_task);
            assert_eq!(&got, b"pong");

            // Saturate client's send buffer so write_all hits real EAGAIN/WouldBlock.
            let chunk = vec![0x55u8; 64 * 1024];
            let mut stuffed_bytes = 0usize;
            loop {
                match send_raw(client.inner.as_raw_fd(), &chunk) {
                    Ok(n) => stuffed_bytes += n,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => panic!("unexpected send error while filling buffer: {err}"),
                }
            }

            let tail = b"tail";
            let write_task = async {
                client.write_all(tail).await.unwrap();
                client.flush().await.unwrap();
            };
            let peer_drain_task = async {
                tokio::task::yield_now().await;
                let mut total = vec![0u8; stuffed_bytes + tail.len()];
                peer.read_exact(&mut total).await.unwrap();
                assert_eq!(&total[stuffed_bytes..], tail);
            };
            tokio::join!(write_task, peer_drain_task);
        }
    }
}
