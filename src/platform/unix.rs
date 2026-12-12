use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use tokio::process::Command;

use super::{current_exe_path, SpawnedChild};

const MAX_AUTHORIZED_KEYS_BYTES: u64 = 1024 * 1024;
const MAX_HOST_KEY_BYTES: u64 = 64 * 1024;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
static HOST_KEY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct OsUser {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
}

pub fn default_host_key_path() -> PathBuf {
    PathBuf::from("/etc/vsock-sshd/ssh_host_ed25519_key")
}

fn is_trusted_host_key_owner(file_uid: u32, effective_uid: u32) -> bool {
    file_uid == 0 || file_uid == effective_uid
}

fn host_key_parent_and_name(path: &Path) -> Result<(&Path, CString)> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty()
        || raw == b"."
        || raw == b".."
        || raw.ends_with(b"/")
        || raw.ends_with(b"/.")
        || raw.ends_with(b"/..")
    {
        bail!("host key path must include a file name");
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("parent directory traversal ('..') is not permitted in host key paths");
    }
    let file_name = path
        .file_name()
        .context("host key path must include a file name")?;
    let c_name = CString::new(file_name.as_bytes()).context("invalid host key file name")?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, c_name))
}

fn verify_containing_dir_for_create(dir: &File, path: &Path, expected_uid: u32) -> Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!("ancestor of {} is not a directory", path.display());
    }
    if !is_trusted_host_key_owner(st.st_uid, expected_uid) {
        bail!(
            "containing directory for {} has untrusted owner uid {} (expected 0 or {})",
            path.display(),
            st.st_uid,
            expected_uid
        );
    }
    let writable_by_others = (st.st_mode & 0o022) != 0;
    let trusted_sticky_dir = st.st_uid == 0 && (st.st_mode & libc::S_ISVTX) != 0;
    if writable_by_others && !trusted_sticky_dir {
        bail!(
            "containing directory for {} is group- or world-writable ({:o}) without sticky bit",
            path.display(),
            st.st_mode & 0o777
        );
    }
    Ok(())
}

fn verify_created_dir_owner_before_chmod(
    st: &libc::stat,
    display_name: &std::ffi::OsStr,
    expected_uid: u32,
) -> Result<()> {
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!(
            "created host key path component '{}' is not a directory",
            display_name.to_string_lossy()
        );
    }
    if !is_trusted_host_key_owner(st.st_uid, expected_uid) {
        bail!(
            "created host key directory '{}' has untrusted owner uid {} (expected 0 or {})",
            display_name.to_string_lossy(),
            st.st_uid,
            expected_uid
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn chmod_dir_opath_0700(tmp_dir: &File, display_name: &std::ffi::OsStr) -> Result<()> {
    const EMPTY_PATH: &[u8] = b"\0";
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fchmodat2,
            tmp_dir.as_raw_fd(),
            EMPTY_PATH.as_ptr().cast::<libc::c_char>(),
            0o700 as libc::mode_t,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOSYS) {
        return Err(err).with_context(|| {
            format!(
                "failed to set mode 0700 on host key directory '{}'",
                display_name.to_string_lossy()
            )
        });
    }

    // Kernels older than Linux 6.6 lack fchmodat2(AT_EMPTY_PATH); fall back to procfs.
    let proc_fd_path = CString::new(format!("/proc/self/fd/{}", tmp_dir.as_raw_fd()))
        .context("invalid proc fd path")?;
    if unsafe { libc::chmod(proc_fd_path.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to set mode 0700 on host key directory '{}' via /proc/self/fd (requires procfs on kernels without fchmodat2 when umask clears owner permissions)",
                display_name.to_string_lossy()
            )
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_host_key_subdir_with_hooks<FOpen, FPublish>(
    parent: &File,
    c_name: &CString,
    display_name: &std::ffi::OsStr,
    full_path: &Path,
    expected_uid: u32,
    mut before_open: FOpen,
    mut before_publish: FPublish,
) -> Result<File>
where
    FOpen: FnMut(&File, &CString) -> Result<()>,
    FPublish: FnMut(&File, &CString) -> Result<()>,
{
    struct TempDirGuard<'a> {
        parent: &'a File,
        name: CString,
        active: bool,
    }
    impl Drop for TempDirGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    libc::unlinkat(
                        self.parent.as_raw_fd(),
                        self.name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
    }

    verify_containing_dir_for_create(parent, full_path, expected_uid)?;

    const MAX_ATTEMPTS: usize = 16;
    let mut c_tmp = None;
    for _ in 0..MAX_ATTEMPTS {
        let seq = HOST_KEY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: u64 = rand::random();
        let candidate = CString::new(format!(
            ".vsock-sshd-hostdir.tmp.{}.{seq}.{nonce:016x}",
            std::process::id()
        ))?;
        if unsafe { libc::mkdirat(parent.as_raw_fd(), candidate.as_ptr(), 0o700) } == 0 {
            c_tmp = Some(candidate);
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err).with_context(|| {
                format!(
                    "failed to create temporary host key directory for '{}'",
                    display_name.to_string_lossy()
                )
            });
        }
    }
    let c_tmp = c_tmp.with_context(|| {
        format!(
            "exhausted temporary host key directory names for '{}'",
            display_name.to_string_lossy()
        )
    })?;
    let mut guard = TempDirGuard {
        parent,
        name: c_tmp,
        active: true,
    };

    before_open(parent, &guard.name)?;

    let open_flags = dir_open_flags() | libc::O_NOFOLLOW;
    let tmp_fd = unsafe { libc::openat(parent.as_raw_fd(), guard.name.as_ptr(), open_flags) };
    if tmp_fd < 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to open temporary host key directory for '{}'",
                display_name.to_string_lossy()
            )
        });
    }
    let tmp_dir = unsafe { File::from_raw_fd(tmp_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(tmp_dir.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if let Err(err) = verify_created_dir_owner_before_chmod(&st, display_name, expected_uid) {
        // Never chmod or remove a directory replaced before openat.
        guard.active = false;
        return Err(err);
    }
    // mkdirat(..., 0o700) never sets group/other bits (0o077) under any umask, so any
    // non-zero 0o077 bit proves the entry was replaced before openat.
    if (st.st_mode & 0o077) != 0 {
        guard.active = false;
        bail!(
            "temporary host key directory '{}' has unexpected group/world permissions ({:o})",
            display_name.to_string_lossy(),
            st.st_mode & 0o777
        );
    }

    // Restrictive umask (e.g. 0777) can clear owner bits on mkdirat(0700). Secure the
    // private temporary directory via O_PATH before exposing `c_name` atomically.
    if (st.st_mode & 0o777) != 0o700 {
        chmod_dir_opath_0700(&tmp_dir, display_name)?;
    }
    verify_dir_fd_strict(&tmp_dir, full_path, expected_uid)?;

    before_publish(parent, c_name)?;

    let rename_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            parent.as_raw_fd(),
            guard.name.as_ptr(),
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rename_rc == 0 {
        guard.active = false;
        return Ok(tmp_dir);
    }

    let rename_err = io::Error::last_os_error();
    if rename_err.kind() == io::ErrorKind::AlreadyExists {
        drop(tmp_dir);
        drop(guard);
        let raced_fd = unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), open_flags) };
        if raced_fd < 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to open host key directory component '{}'",
                    display_name.to_string_lossy()
                )
            });
        }
        return Ok(unsafe { File::from_raw_fd(raced_fd) });
    }
    Err(rename_err).with_context(|| {
        format!(
            "failed to publish host key directory component '{}'",
            display_name.to_string_lossy()
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn open_created_dir_and_chmod_0700(
    parent: &File,
    c_name: &CString,
    display_name: &std::ffi::OsStr,
    expected_uid: u32,
) -> Result<File> {
    let ro_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let next_fd = unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), ro_flags) };
    if next_fd >= 0 {
        let dir = unsafe { File::from_raw_fd(next_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        verify_created_dir_owner_before_chmod(&st, display_name, expected_uid)?;
        if (st.st_mode & 0o777) != 0o700 && unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        return Ok(dir);
    }

    let err = io::Error::last_os_error();
    if err.kind() != io::ErrorKind::PermissionDenied {
        return Err(err).with_context(|| {
            format!(
                "failed to open host key directory component '{}'",
                display_name.to_string_lossy()
            )
        });
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    verify_created_dir_owner_before_chmod(&st, display_name, expected_uid)?;
    if unsafe {
        libc::fchmodat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            0o700,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to set mode 0700 on host key directory '{}'",
                display_name.to_string_lossy()
            )
        });
    }
    let reopened = unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), ro_flags) };
    if reopened < 0 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to open host key directory component '{}'",
                display_name.to_string_lossy()
            )
        });
    }
    Ok(unsafe { File::from_raw_fd(reopened) })
}

/// Walk `path` component-by-component without following symlinks, creating missing
/// subdirectories with mode `0700` while never altering existing directories.
fn ensure_host_key_dir_no_symlinks(path: &Path, expected_uid: u32) -> Result<File> {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("parent directory traversal ('..') is not permitted in host key paths");
    }

    let mut components = path.components().peekable();
    let is_root = matches!(components.peek(), Some(std::path::Component::RootDir));
    if is_root {
        components.next();
    }
    let root_c: &[u8] = if is_root { b"/\0" } else { b".\0" };
    let root_fd = unsafe { libc::open(root_c.as_ptr().cast(), dir_open_flags()) };
    if root_fd < 0 {
        let label = if is_root { "/" } else { "." };
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed to open directory '{label}'"));
    }
    let mut current = unsafe { File::from_raw_fd(root_fd) };

    for comp in components {
        match comp {
            std::path::Component::Normal(name) => {
                let c_name =
                    CString::new(name.as_bytes()).context("invalid directory component in path")?;
                let open_flags = dir_open_flags() | libc::O_NOFOLLOW;

                let existing_fd =
                    unsafe { libc::openat(current.as_raw_fd(), c_name.as_ptr(), open_flags) };
                let next_dir = if existing_fd >= 0 {
                    unsafe { File::from_raw_fd(existing_fd) }
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::NotFound {
                        return Err(err).with_context(|| {
                            format!(
                                "failed to open host key directory component '{}'",
                                name.to_string_lossy()
                            )
                        });
                    }
                    #[cfg(target_os = "linux")]
                    {
                        create_host_key_subdir_with_hooks(
                            &current,
                            &c_name,
                            name,
                            path,
                            expected_uid,
                            |_, _| Ok(()),
                            |_, _| Ok(()),
                        )?
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        verify_containing_dir_for_create(&current, path, expected_uid)?;
                        if unsafe { libc::mkdirat(current.as_raw_fd(), c_name.as_ptr(), 0o700) }
                            == 0
                        {
                            let created_dir = open_created_dir_and_chmod_0700(
                                &current,
                                &c_name,
                                name,
                                expected_uid,
                            )?;
                            verify_dir_fd_strict(&created_dir, path, expected_uid)?;
                            created_dir
                        } else {
                            let mkdir_err = io::Error::last_os_error();
                            if mkdir_err.kind() != io::ErrorKind::AlreadyExists {
                                return Err(mkdir_err).with_context(|| {
                                    format!(
                                        "failed to create host key directory component '{}'",
                                        name.to_string_lossy()
                                    )
                                });
                            }
                            let raced_fd = unsafe {
                                libc::openat(current.as_raw_fd(), c_name.as_ptr(), open_flags)
                            };
                            if raced_fd < 0 {
                                return Err(io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "failed to open host key directory component '{}'",
                                        name.to_string_lossy()
                                    )
                                });
                            }
                            unsafe { File::from_raw_fd(raced_fd) }
                        }
                    }
                };
                current = next_dir;
            }
            std::path::Component::CurDir => continue,
            std::path::Component::ParentDir => {
                bail!("parent directory traversal ('..') is not permitted in host key paths");
            }
            _ => {}
        }
    }

    verify_dir_fd_strict(&current, path, expected_uid)?;
    Ok(current)
}

fn sync_dir_best_effort(dir_fd: &File) {
    let readable = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if readable >= 0 {
        let dir = unsafe { File::from_raw_fd(readable) };
        let _ = unsafe { libc::fsync(dir.as_raw_fd()) };
    }
}

fn open_exclusive_temp_host_key(
    dir_fd: &File,
    path: &Path,
    mut next_name: impl FnMut(usize) -> String,
) -> Result<(CString, File)> {
    const MAX_ATTEMPTS: usize = 16;
    for attempt in 0..MAX_ATTEMPTS {
        let c_tmp = CString::new(next_name(attempt))?;
        let tmp_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if tmp_fd >= 0 {
            return Ok((c_tmp, unsafe { File::from_raw_fd(tmp_fd) }));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err.into());
        }
    }
    // Never propagate temp-name collisions as AlreadyExists so callers do not
    // confuse a stale temp file with a concurrently published final key.
    Err(io::Error::other(format!(
        "exhausted temporary host key filenames for {}",
        path.display()
    ))
    .into())
}

/// Atomically publish a new host private key with `0600` permissions via a
/// same-directory temporary file and no-replace `linkat`, never overwriting or
/// following symlinks and never altering pre-existing parent directories.
pub fn write_host_key_strict(path: &Path, pem: &[u8]) -> Result<()> {
    struct TempFileGuard<'a> {
        dir_fd: &'a File,
        name: CString,
    }
    impl Drop for TempFileGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                libc::unlinkat(self.dir_fd.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }

    let (parent, c_target) = host_key_parent_and_name(path)?;
    let effective_uid = unsafe { libc::geteuid() };
    let dir_fd = ensure_host_key_dir_no_symlinks(parent, effective_uid)?;

    // Reject an existing symlink (even dangling) or existing entry before creating a temp file.
    let mut existing_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_target.as_ptr(),
            &mut existing_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        if (existing_st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            bail!("host key path {} is a symlink (refused)", path.display());
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("host key {} already exists", path.display()),
        )
        .into());
    }
    let pre_err = io::Error::last_os_error();
    if pre_err.kind() != io::ErrorKind::NotFound {
        return Err(pre_err.into());
    }

    let (c_tmp, mut tmp_file) = open_exclusive_temp_host_key(&dir_fd, path, |_| {
        let seq = HOST_KEY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: u64 = rand::random();
        format!(
            ".vsock-sshd-hostkey.tmp.{}.{seq}.{nonce:016x}",
            std::process::id()
        )
    })?;
    let _cleanup = TempFileGuard {
        dir_fd: &dir_fd,
        name: c_tmp.clone(),
    };
    let tmp_meta = tmp_file.metadata()?;
    if (tmp_meta.mode() & 0o777) != 0o600
        && unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0
    {
        return Err(io::Error::last_os_error().into());
    }

    tmp_file.write_all(pem)?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    if unsafe {
        libc::linkat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            c_target.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }

    sync_dir_best_effort(&dir_fd);
    Ok(())
}

/// Open and validate an existing host private key fail-closed:
/// - Rejects symlinks (`O_NOFOLLOW`) on any path component.
/// - Requires immediate parent directory to be owned by root or `geteuid()` and not group/world-writable.
/// - Requires regular file, owned by root or `geteuid()`, with no group/world permissions (`mode & 0o077 == 0`).
/// - Returns `Ok(None)` if the key (or its missing parent directory) does not exist yet.
pub fn read_host_key_strict(path: &Path) -> Result<Option<String>> {
    let (parent, c_target) = host_key_parent_and_name(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("host key path {} is a symlink (refused)", path.display());
        }
        Ok(_) | Err(_) => {}
    }

    let effective_uid = unsafe { libc::geteuid() };
    let parent_dir = match open_dir_no_symlinks(parent) {
        Ok(dir) => dir,
        Err(err) => {
            if err.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
            }) {
                return Ok(None);
            }
            return Err(err);
        }
    };
    verify_dir_fd_strict(&parent_dir, parent, effective_uid)?;

    let fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            c_target.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err).with_context(|| format!("failed to open host key {}", path.display()));
    }
    let file = unsafe { File::from_raw_fd(fd) };

    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("host key {} is not a regular file", path.display());
    }
    if !is_trusted_host_key_owner(meta.uid(), effective_uid) {
        bail!(
            "host key {} has untrusted owner uid {} (expected 0 or {})",
            path.display(),
            meta.uid(),
            effective_uid
        );
    }
    if (meta.mode() & 0o077) != 0 {
        bail!(
            "host key {} has unsafe permissions {:o} (group/world access forbidden)",
            path.display(),
            meta.mode() & 0o777
        );
    }
    if meta.len() > MAX_HOST_KEY_BYTES {
        bail!("host key {} exceeds 64 KiB limit", path.display());
    }

    let mut contents = String::new();
    let mut reader = file.take(MAX_HOST_KEY_BYTES + 1);
    reader.read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_HOST_KEY_BYTES {
        bail!("host key {} exceeds 64 KiB limit", path.display());
    }
    Ok(Some(contents))
}

/// Thread-safe lookup against system NSS / `/etc/passwd` via `getpwnam_r`.
pub fn lookup_user(username: &str) -> Result<Option<OsUser>> {
    if username.is_empty() || username.contains('\0') {
        return Ok(None);
    }

    let c_name = CString::new(username)?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];

    loop {
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65_536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
        break;
    }

    if result.is_null() {
        return Ok(None);
    }

    let home = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_string_lossy()
        .into_owned();
    let shell = unsafe { CStr::from_ptr(pwd.pw_shell) }
        .to_string_lossy()
        .into_owned();

    // Refuse accounts explicitly locked out via nologin/false shells.
    if matches!(
        shell.as_str(),
        "/sbin/nologin" | "/usr/sbin/nologin" | "/bin/false" | "/usr/bin/false"
    ) {
        return Ok(None);
    }

    Ok(Some(OsUser {
        username: username.to_owned(),
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        home: PathBuf::from(home),
        shell: if shell.is_empty() {
            PathBuf::from("/bin/sh")
        } else {
            PathBuf::from(shell)
        },
    }))
}

fn dir_open_flags() -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC
    }
    #[cfg(not(target_os = "linux"))]
    {
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC
    }
}

fn open_dir_no_symlinks(path: &Path) -> Result<File> {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("parent directory traversal ('..') is not permitted in authorized_keys paths");
    }

    let mut components = path.components().peekable();
    let is_root = matches!(components.peek(), Some(std::path::Component::RootDir));
    if is_root {
        components.next();
    }
    let root_c: &[u8] = if is_root { b"/\0" } else { b".\0" };
    let root_fd = unsafe { libc::open(root_c.as_ptr().cast(), dir_open_flags()) };
    if root_fd < 0 {
        let label = if is_root { "/" } else { "." };
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed to open directory '{label}'"));
    }
    let mut current_file = unsafe { File::from_raw_fd(root_fd) };

    for comp in components {
        match comp {
            std::path::Component::Normal(name) => {
                let c_name =
                    CString::new(name.as_bytes()).context("invalid directory component in path")?;
                let next_fd = unsafe {
                    libc::openat(
                        current_file.as_raw_fd(),
                        c_name.as_ptr(),
                        dir_open_flags() | libc::O_NOFOLLOW,
                    )
                };
                if next_fd < 0 {
                    return Err(io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed to open directory component '{}'",
                            name.to_string_lossy()
                        )
                    });
                }
                current_file = unsafe { File::from_raw_fd(next_fd) };
            }
            std::path::Component::CurDir => continue,
            std::path::Component::ParentDir => {
                bail!(
                    "parent directory traversal ('..') is not permitted in authorized_keys paths"
                );
            }
            _ => {}
        }
    }
    Ok(current_file)
}

fn verify_dir_fd_strict(dir: &File, path: &Path, expected_uid: u32) -> Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if st.st_uid != expected_uid && st.st_uid != 0 {
        bail!(
            "directory {} has untrusted owner uid {} (expected 0 or {})",
            path.display(),
            st.st_uid,
            expected_uid
        );
    }
    if (st.st_mode & 0o022) != 0 {
        bail!(
            "directory {} is group- or world-writable ({:o})",
            path.display(),
            st.st_mode & 0o777
        );
    }
    Ok(())
}

fn verify_dir_strict(path: &Path, expected_uid: u32) -> Result<File> {
    let dir = open_dir_no_symlinks(path)?;
    verify_dir_fd_strict(&dir, path, expected_uid)?;
    Ok(dir)
}

fn is_trusted_file_owner(file_uid: u32, user_uid: u32, is_custom_file: bool) -> bool {
    if is_custom_file {
        file_uid == user_uid
    } else {
        file_uid == user_uid || file_uid == 0
    }
}

/// Open and validate authorized_keys enforcing OpenSSH StrictModes:
/// - Directory and authorized_keys file must be owned by `user.uid` or root (`0`).
/// - Standalone custom files must be owned by `user.uid` (or root for root) to preserve user isolation.
/// - None may be group- or world-writable (`mode & 0o022 == 0`).
/// - `authorized_keys` is opened with `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` to prevent symlink traversal and FIFO hangs.
/// - File must be a regular file, size capped at 1 MiB.
pub fn read_authorized_keys_strict(
    user: &OsUser,
    custom_path: Option<&Path>,
) -> Result<Option<String>> {
    let (dir_file, file_name, is_custom_file) = match custom_path {
        Some(p) => {
            let is_dir = match std::fs::symlink_metadata(p) {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!("authorized_keys path {} is a symlink", p.display());
                }
                Ok(m) => m.is_dir(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            if is_dir {
                let dir_file = verify_dir_strict(p, user.uid)?;
                let name = CString::new(user.username.as_bytes())
                    .context("invalid username for authorized_keys lookup")?;
                (dir_file, name, false)
            } else {
                let parent = p.parent().unwrap_or_else(|| Path::new("."));
                let parent_dir = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                let parent_file = verify_dir_strict(parent_dir, user.uid)?;
                let file_name = p
                    .file_name()
                    .context("invalid custom authorized_keys file path")?;
                let name = CString::new(file_name.as_bytes())
                    .context("invalid custom authorized_keys file name")?;
                (parent_file, name, true)
            }
        }
        None => {
            let home_dir = verify_dir_strict(&user.home, user.uid)?;
            let ssh_name = CString::new(".ssh").unwrap();
            let ssh_fd = unsafe {
                libc::openat(
                    home_dir.as_raw_fd(),
                    ssh_name.as_ptr(),
                    dir_open_flags() | libc::O_NOFOLLOW,
                )
            };
            if ssh_fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(err.into());
            }
            let ssh_dir_file = unsafe { File::from_raw_fd(ssh_fd) };
            verify_dir_fd_strict(&ssh_dir_file, &user.home.join(".ssh"), user.uid)?;
            let name = CString::new("authorized_keys").unwrap();
            (ssh_dir_file, name, false)
        }
    };

    let fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            file_name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err.into());
    }
    let file = unsafe { File::from_raw_fd(fd) };

    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("authorized_keys is not a regular file");
    }

    if !is_trusted_file_owner(meta.uid(), user.uid, is_custom_file) {
        bail!("authorized_keys has untrusted owner uid {}", meta.uid());
    }

    if (meta.mode() & 0o022) != 0 {
        bail!(
            "authorized_keys has unsafe permissions {:o}",
            meta.mode() & 0o777
        );
    }
    if meta.len() > MAX_AUTHORIZED_KEYS_BYTES {
        bail!("authorized_keys exceeds 1 MiB limit");
    }

    let mut contents = String::new();
    let mut reader = file.take(MAX_AUTHORIZED_KEYS_BYTES + 1);
    reader.read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_AUTHORIZED_KEYS_BYTES {
        bail!("authorized_keys exceeds 1 MiB limit");
    }
    Ok(Some(contents))
}

pub fn spawn_exec(user: &OsUser, command: &str) -> Result<SpawnedChild> {
    spawn_impersonated(user, &user.shell, &["-c", command], false)
}

pub fn spawn_internal_sftp(user: &OsUser) -> Result<SpawnedChild> {
    let exe = current_exe_path()?;
    // Lock down the internal SFTP worker with PR_SET_NO_NEW_PRIVS.
    spawn_impersonated(user, &exe, &["--internal-sftp"], true)
}

/// Spawn a child process strictly impersonating `user`:
/// 1. `initgroups` (clears root supplementary groups and loads user groups)
/// 2. `setresgid` (permanently drops real, effective, saved GID)
/// 3. `setresuid` (permanently drops real, effective, saved UID)
/// 4. Optional `PR_SET_NO_NEW_PRIVS` (enabled for internal SFTP worker)
/// 5. Fail-closed post-drop credential verification before `execve`.
fn spawn_impersonated(
    user: &OsUser,
    program: &Path,
    args: &[&str],
    no_new_privs: bool,
) -> Result<SpawnedChild> {
    let c_user = CString::new(user.username.as_str())?;
    let uid = user.uid;
    let gid = user.gid;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(&user.home)
        .env_clear()
        .env("HOME", &user.home)
        .env("USER", &user.username)
        .env("LOGNAME", &user.username)
        .env("SHELL", &user.shell)
        .env("PATH", DEFAULT_PATH);

    unsafe {
        cmd.pre_exec(move || {
            // Only root can change supplementary groups via initgroups.
            if libc::geteuid() == 0 && libc::initgroups(c_user.as_ptr(), gid as libc::gid_t) != 0 {
                return Err(io::Error::last_os_error());
            }

            #[cfg(target_os = "linux")]
            {
                if libc::setresgid(gid, gid, gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setresuid(uid, uid, uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if no_new_privs && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            #[cfg(not(target_os = "linux"))]
            {
                let _ = no_new_privs;
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            // Fail-closed invariant check: child must never execute with residual privileges.
            if libc::getuid() != uid
                || libc::geteuid() != uid
                || libc::getgid() != gid
                || libc::getegid() != gid
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "credential drop verification failed",
                ));
            }

            Ok(())
        });
    }

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "failed to spawn {} as {} (uid={})",
            program.display(),
            user.username,
            user.uid
        )
    })?;

    let stdin = child.stdin.take().context("missing child stdin")?;
    let stdout = child.stdout.take().context("missing child stdout")?;
    let stderr = child.stderr.take().context("missing child stderr")?;

    let wait_fn = Box::pin(async move {
        match child.wait().await {
            Ok(status) => status.code().unwrap_or(1) as u32,
            Err(_) => 1,
        }
    });

    Ok(SpawnedChild::new(
        Box::pin(stdin),
        Box::pin(stdout),
        Box::pin(stderr),
        wait_fn,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn current_test_user(home: PathBuf) -> OsUser {
        OsUser {
            username: "testuser".into(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            home,
            shell: PathBuf::from("/bin/sh"),
        }
    }

    #[test]
    fn lookup_user_rejects_empty_and_nul() {
        assert!(lookup_user("").unwrap().is_none());
        assert!(lookup_user("bad\0user").unwrap().is_none());
    }

    #[test]
    fn strict_authorized_keys_accepts_safe_modes_and_rejects_unsafe() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();

        let user = current_test_user(home.clone());
        assert_eq!(read_authorized_keys_strict(&user, None).unwrap(), None);

        let ssh_dir = home.join(".ssh");
        std::fs::create_dir(&ssh_dir).unwrap();
        std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let key_file = ssh_dir.join("authorized_keys");
        std::fs::write(&key_file, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Valid 0700/0700/0600 passes
        let content = read_authorized_keys_strict(&user, None).unwrap().unwrap();
        assert!(content.contains("ssh-ed25519"));

        // Group-writable authorized_keys must be rejected
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(read_authorized_keys_strict(&user, None).is_err());

        // Restore key_file, make .ssh group-writable -> must be rejected
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(read_authorized_keys_strict(&user, None).is_err());

        // Symlinked authorized_keys must be rejected via O_NOFOLLOW
        std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = home.join("other_keys");
        std::fs::write(&target, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA symlink\n").unwrap();
        std::fs::remove_file(&key_file).unwrap();
        symlink(&target, &key_file).unwrap();
        assert!(read_authorized_keys_strict(&user, None).is_err());
    }

    #[test]
    fn strict_file_owner_isolation_policy() {
        assert!(!is_trusted_file_owner(0, 1000, true));
        assert!(is_trusted_file_owner(0, 1000, false));
        assert!(!is_trusted_file_owner(1001, 1000, true));
        assert!(is_trusted_file_owner(1000, 1000, true));
        assert!(is_trusted_file_owner(0, 0, true));
        assert!(!is_trusted_file_owner(1000, 0, true));
    }

    #[test]
    fn strict_custom_authorized_keys_validation_and_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let user = current_test_user(dir.clone());
        let custom_file = dir.join("custom_keys");

        // 1. Valid custom file passes
        std::fs::write(
            &custom_file,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA custom\n",
        )
        .unwrap();
        std::fs::set_permissions(&custom_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let content = read_authorized_keys_strict(&user, Some(&custom_file))
            .unwrap()
            .unwrap();
        assert!(content.contains("custom"));

        // 2. Group/world-writable custom file rejected
        std::fs::set_permissions(&custom_file, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_authorized_keys_strict(&user, Some(&custom_file)).is_err());
        std::fs::set_permissions(&custom_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 3. Group/world-writable parent dir rejected
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_authorized_keys_strict(&user, Some(&custom_file)).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 4. Symlink custom file rejected
        let sym_file = dir.join("sym_keys");
        symlink(&custom_file, &sym_file).unwrap();
        assert!(read_authorized_keys_strict(&user, Some(&sym_file)).is_err());

        // 5. User isolation: when running unprivileged `dir` belongs to `user.uid`, so parent dir
        // check rejects `other_user`; if privileged (`uid == 0`), chown `custom_file` to `other_uid`
        // inside root-owned `dir` so the standalone file-owner check itself rejects it.
        let other_uid = user.uid + 1;
        let other_user = OsUser {
            username: "otheruser".into(),
            uid: other_uid,
            gid: user.gid + 1,
            home: dir.clone(),
            shell: PathBuf::from("/bin/sh"),
        };
        assert!(read_authorized_keys_strict(&other_user, Some(&custom_file)).is_err());
        if unsafe { libc::geteuid() } == 0 {
            let root_owned_other_file = dir.join("other_owned_keys");
            std::fs::write(
                &root_owned_other_file,
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA other\n",
            )
            .unwrap();
            std::fs::set_permissions(
                &root_owned_other_file,
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let rc = unsafe {
                libc::chown(
                    CString::new(root_owned_other_file.as_os_str().as_bytes())
                        .unwrap()
                        .as_ptr(),
                    other_uid,
                    user.gid + 1,
                )
            };
            assert_eq!(rc, 0);
            let err = read_authorized_keys_strict(&user, Some(&root_owned_other_file))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("untrusted owner uid"),
                "unexpected error: {err}"
            );
        }

        // 6. Directory mode: looks up <dir>/<username>
        let per_user_file = dir.join(&user.username);
        std::fs::write(
            &per_user_file,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA per_user\n",
        )
        .unwrap();
        std::fs::set_permissions(&per_user_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let per_user_content = read_authorized_keys_strict(&user, Some(&dir))
            .unwrap()
            .unwrap();
        assert!(per_user_content.contains("per_user"));

        // 7. Oversized file (> 1 MiB) rejected
        let large_file = dir.join("large_keys");
        let large_data = vec![b'A'; (MAX_AUTHORIZED_KEYS_BYTES + 10) as usize];
        std::fs::write(&large_file, large_data).unwrap();
        std::fs::set_permissions(&large_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_authorized_keys_strict(&user, Some(&large_file)).is_err());

        // 8. Symlinked custom directory rejected
        let sym_dir = tmp.path().join("sym_dir");
        symlink(&dir, &sym_dir).unwrap();
        assert!(read_authorized_keys_strict(&user, Some(&sym_dir)).is_err());

        // 9. Intermediate symlink component rejected in both directory and file modes
        let nested_dir = dir.join("nested");
        std::fs::create_dir(&nested_dir).unwrap();
        std::fs::set_permissions(&nested_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let nested_user_file = nested_dir.join(&user.username);
        std::fs::write(
            &nested_user_file,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA nested\n",
        )
        .unwrap();
        std::fs::set_permissions(&nested_user_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let sym_nested_dir = sym_dir.join("nested");
        assert!(read_authorized_keys_strict(&user, Some(&sym_nested_dir)).is_err());
        assert!(
            read_authorized_keys_strict(&user, Some(&sym_nested_dir.join(&user.username))).is_err()
        );

        // 10. Parent directory traversal ('..') rejected
        assert!(read_authorized_keys_strict(
            &user,
            Some(&nested_dir.join("..").join("custom_keys"))
        )
        .is_err());

        // 11. Pinned directory descriptor prevents TOCTOU directory replacement:
        // replacing the path after verify_dir_strict still resolves inside the original inode.
        let pinned_dir = verify_dir_strict(&nested_dir, user.uid).unwrap();
        let moved_dir = dir.join("nested_moved");
        std::fs::rename(&nested_dir, &moved_dir).unwrap();
        std::fs::create_dir(&nested_dir).unwrap();
        std::fs::set_permissions(&nested_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let replaced_file = nested_dir.join(&user.username);
        std::fs::write(
            &replaced_file,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA attacker\n",
        )
        .unwrap();
        let c_name = CString::new(user.username.as_bytes()).unwrap();
        let fd = unsafe {
            libc::openat(
                pinned_dir.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        let mut pinned_content = String::new();
        unsafe { File::from_raw_fd(fd) }
            .read_to_string(&mut pinned_content)
            .unwrap();
        assert!(pinned_content.contains("nested"));
        assert!(!pinned_content.contains("attacker"));

        // 12. Search-only (execute without read, 0o111) ancestor traversal succeeds on Linux
        let search_only_ancestor = tmp.path().join("search_only_ancestor");
        let under_search = search_only_ancestor.join("inner");
        std::fs::create_dir_all(&under_search).unwrap();
        std::fs::set_permissions(&under_search, std::fs::Permissions::from_mode(0o700)).unwrap();
        let search_key_file = under_search.join("custom_keys");
        std::fs::write(
            &search_key_file,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA search_only\n",
        )
        .unwrap();
        std::fs::set_permissions(&search_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(
            &search_only_ancestor,
            std::fs::Permissions::from_mode(0o111),
        )
        .unwrap();
        let search_res = read_authorized_keys_strict(&user, Some(&search_key_file));
        // Restore writable mode before TempDir cleanup runs.
        std::fs::set_permissions(
            &search_only_ancestor,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let search_content = search_res
            .expect("traversal through search-only 0111 ancestor should succeed")
            .expect("key content should be present");
        assert!(search_content.contains("search_only"));
    }

    #[test]
    fn write_host_key_strict_sets_0700_dir_and_0600_file() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = tmp.path().join("keys").join("ssh_host_ed25519_key");
        write_host_key_strict(&key_path, b"dummy-host-key").unwrap();

        let dir_mode = std::fs::metadata(key_path.parent().unwrap())
            .unwrap()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&key_path).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        assert_eq!(std::fs::read(&key_path).unwrap(), b"dummy-host-key");
    }

    #[test]
    fn write_host_key_strict_preserves_existing_parent_and_rejects_overwrite_or_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let etc_like = tmp.path().join("etc_like");
        std::fs::create_dir(&etc_like).unwrap();
        std::fs::set_permissions(&etc_like, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Creating a key inside a pre-existing 0755 dir or nested new dir must never chmod 0755 -> 0700.
        let direct_key = etc_like.join("ssh_host_direct_key");
        write_host_key_strict(&direct_key, b"first-key").unwrap();
        assert_eq!(
            std::fs::metadata(&etc_like).unwrap().mode() & 0o777,
            0o755,
            "pre-existing parent permissions must stay unchanged"
        );

        let nested_key = etc_like.join("vsock-sshd").join("ssh_host_ed25519_key");
        write_host_key_strict(&nested_key, b"nested-key").unwrap();
        assert_eq!(std::fs::metadata(&etc_like).unwrap().mode() & 0o777, 0o755);
        assert_eq!(
            std::fs::metadata(nested_key.parent().unwrap())
                .unwrap()
                .mode()
                & 0o777,
            0o700
        );

        // Re-writing an existing key must fail with AlreadyExists without truncating/overwriting.
        let err = write_host_key_strict(&direct_key, b"overwrite-attempt").unwrap_err();
        let is_already_exists = err.chain().any(|c| {
            c.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
        });
        assert!(is_already_exists, "expected AlreadyExists, got: {err}");
        assert_eq!(std::fs::read(&direct_key).unwrap(), b"first-key");

        // Pre-existing symlink target (live and dangling) must be rejected without touching target.
        let victim = etc_like.join("victim");
        std::fs::write(&victim, b"preserve-me").unwrap();
        let live_link = etc_like.join("live_symlink_key");
        symlink(&victim, &live_link).unwrap();
        assert!(write_host_key_strict(&live_link, b"hijack").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"preserve-me");

        let dangling_target = etc_like.join("does_not_exist");
        let dangling_link = etc_like.join("dangling_symlink_key");
        symlink(&dangling_target, &dangling_link).unwrap();
        assert!(write_host_key_strict(&dangling_link, b"hijack").is_err());
        assert!(!dangling_target.exists());

        // Group/world-writable existing parent dir must fail closed rather than silently chmod'ing
        // or creating child subdirectories beneath it.
        let writable_dir = tmp.path().join("world_writable");
        std::fs::create_dir(&writable_dir).unwrap();
        std::fs::set_permissions(&writable_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(write_host_key_strict(&writable_dir.join("key"), b"k").is_err());
        let missing_child = writable_dir.join("missing_child");
        assert!(write_host_key_strict(&missing_child.join("key"), b"k").is_err());
        assert!(
            !missing_child.exists(),
            "must reject unsafe containing directory before creating child subdirectory"
        );

        // Symlinked ancestor directory and '..' traversal must be rejected.
        let sym_dir = tmp.path().join("sym_dir");
        symlink(&etc_like, &sym_dir).unwrap();
        assert!(write_host_key_strict(&sym_dir.join("key"), b"k").is_err());
        assert!(write_host_key_strict(&etc_like.join("..").join("key"), b"k").is_err());
    }

    #[test]
    fn temp_host_key_creation_retries_collisions_and_never_returns_already_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("keys");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let key_path = dir.join("ssh_host_ed25519_key");
        let stale_name = ".vsock-sshd-hostkey.tmp.stale";
        std::fs::write(dir.join(stale_name), "leftover").unwrap();

        let dir_fd = ensure_host_key_dir_no_symlinks(&dir, unsafe { libc::geteuid() })
            .expect("open temp dir");

        let (chosen, _file) = open_exclusive_temp_host_key(&dir_fd, &key_path, |attempt| {
            if attempt == 0 {
                stale_name.to_string()
            } else {
                format!("{stale_name}.retry.{attempt}")
            }
        })
        .expect("collision on attempt 0 must retry and succeed");
        assert_eq!(
            chosen.to_str().unwrap(),
            ".vsock-sshd-hostkey.tmp.stale.retry.1"
        );
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), chosen.as_ptr(), 0) };

        let exhausted_err =
            open_exclusive_temp_host_key(&dir_fd, &key_path, |_| stale_name.to_string())
                .unwrap_err();
        assert!(
            !exhausted_err.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
            }),
            "temp filename exhaustion must not return AlreadyExists: {exhausted_err}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn create_host_key_subdir_never_chmods_replacement_directory() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let parent_fd = open_dir_no_symlinks(tmp.path()).unwrap();
        let expected_uid = unsafe { libc::geteuid() };

        // Case A: Safe 0755 directory wins the race before renameat2(RENAME_NOREPLACE):
        // its mode must stay 0755 (never chmodded to 0700) and temp dir must be cleaned up.
        let safe_name = std::ffi::OsStr::new("safe_raced_dir");
        let safe_c = CString::new("safe_raced_dir").unwrap();
        let safe_target = tmp.path().join(safe_name);
        let safe_dir = create_host_key_subdir_with_hooks(
            &parent_fd,
            &safe_c,
            safe_name,
            &safe_target,
            expected_uid,
            |_, _| Ok(()),
            |_, _| {
                std::fs::create_dir(&safe_target)?;
                std::fs::set_permissions(&safe_target, std::fs::Permissions::from_mode(0o755))?;
                Ok(())
            },
        )
        .unwrap();
        verify_dir_fd_strict(&safe_dir, &safe_target, expected_uid).unwrap();
        assert_eq!(
            std::fs::metadata(&safe_target).unwrap().mode() & 0o777,
            0o755
        );

        // Case B: Unsafe 0777 directory wins the final-name race: must NOT be chmodded to 0700,
        // and strict validation must fail closed on it.
        let unsafe_name = std::ffi::OsStr::new("unsafe_raced_dir");
        let unsafe_c = CString::new("unsafe_raced_dir").unwrap();
        let unsafe_target = tmp.path().join(unsafe_name);
        let unsafe_dir = create_host_key_subdir_with_hooks(
            &parent_fd,
            &unsafe_c,
            unsafe_name,
            &unsafe_target,
            expected_uid,
            |_, _| Ok(()),
            |_, _| {
                std::fs::create_dir(&unsafe_target)?;
                std::fs::set_permissions(&unsafe_target, std::fs::Permissions::from_mode(0o777))?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&unsafe_target).unwrap().mode() & 0o777,
            0o777
        );
        assert!(verify_dir_fd_strict(&unsafe_dir, &unsafe_target, expected_uid).is_err());

        // Case C: Existing 0755 directory replaces the temporary entry between mkdirat and
        // openat(O_PATH): must fail closed BEFORE chmod and preserve its 0755 mode.
        let swapped_name = std::ffi::OsStr::new("swapped_tmp_target");
        let swapped_c = CString::new("swapped_tmp_target").unwrap();
        let swapped_target = tmp.path().join(swapped_name);
        let existing_0755 = tmp.path().join("preexisting_0755");
        std::fs::create_dir(&existing_0755).unwrap();
        std::fs::set_permissions(&existing_0755, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut swapped_path = None;
        let tmp_race_res = create_host_key_subdir_with_hooks(
            &parent_fd,
            &swapped_c,
            swapped_name,
            &swapped_target,
            expected_uid,
            |_, tmp_entry| {
                let path = tmp.path().join(tmp_entry.to_str().unwrap());
                std::fs::remove_dir(&path)?;
                std::fs::rename(&existing_0755, &path)?;
                swapped_path = Some(path);
                Ok(())
            },
            |_, _| Ok(()),
        );
        assert!(
            tmp_race_res.is_err(),
            "replacing temp dir before openat must fail closed"
        );
        let swapped_path = swapped_path.expect("before_open hook must run");
        assert_eq!(
            std::fs::metadata(&swapped_path).unwrap().mode() & 0o777,
            0o755,
            "replaced temp dir must never be chmodded"
        );
        std::fs::remove_dir(&swapped_path).unwrap();

        // Restore 0700 for TempDir cleanup and verify zero leftover temp dirs remain.
        std::fs::set_permissions(&unsafe_target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "unexpected leftover temp directories: {leftovers:?}"
        );
    }

    #[test]
    fn read_host_key_strict_validates_perms_owner_type_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("keys");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let key_path = dir.join("ssh_host_ed25519_key");
        // Missing key and missing subdirectory both yield Ok(None).
        assert_eq!(read_host_key_strict(&key_path).unwrap(), None);
        assert_eq!(
            read_host_key_strict(&dir.join("missing").join("key")).unwrap(),
            None
        );

        std::fs::write(&key_path, "valid-key-pem").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_host_key_strict(&key_path).unwrap().as_deref(),
            Some("valid-key-pem")
        );

        // Read-only owner mode 0400 also has zero group/world permissions.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            read_host_key_strict(&key_path).unwrap().as_deref(),
            Some("valid-key-pem")
        );

        // Any group or world permission bit must be rejected fail-closed.
        for bad_mode in [0o644, 0o640, 0o620, 0o604] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                read_host_key_strict(&key_path).is_err(),
                "mode {bad_mode:o} must be rejected"
            );
        }
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Untrusted group/world-writable parent dir must be rejected.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(read_host_key_strict(&key_path).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Symlink key and symlink ancestor must be rejected.
        let sym_key = dir.join("sym_key");
        symlink(&key_path, &sym_key).unwrap();
        assert!(read_host_key_strict(&sym_key).is_err());
        let sym_dir = tmp.path().join("sym_dir");
        symlink(&dir, &sym_dir).unwrap();
        assert!(read_host_key_strict(&sym_dir.join("ssh_host_ed25519_key")).is_err());

        // Directory at key path and oversized key (> 64 KiB) must be rejected.
        let subdir = dir.join("dir_as_key");
        std::fs::create_dir(&subdir).unwrap();
        assert!(read_host_key_strict(&subdir).is_err());

        let big_key = dir.join("oversized_key");
        std::fs::write(&big_key, vec![b'A'; (MAX_HOST_KEY_BYTES + 1) as usize]).unwrap();
        std::fs::set_permissions(&big_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_host_key_strict(&big_key).is_err());

        // Owner policy: root only accepts uid 0; non-root accepts 0 or own euid.
        assert!(is_trusted_host_key_owner(0, 0));
        assert!(!is_trusted_host_key_owner(1000, 0));
        assert!(is_trusted_host_key_owner(0, 1000));
        assert!(is_trusted_host_key_owner(1000, 1000));
        assert!(!is_trusted_host_key_owner(1001, 1000));
    }

    #[test]
    fn host_key_paths_reject_trailing_slashes_and_dot_dir() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        for raw_suffix in ["host/", "host/.", "host/..", ".", "..", ""] {
            let invalid = if raw_suffix.is_empty() {
                PathBuf::from("")
            } else {
                PathBuf::from(format!("{}/{}", tmp.path().display(), raw_suffix))
            };
            assert!(
                write_host_key_strict(&invalid, b"dummy").is_err(),
                "write_host_key_strict must reject directory-like path {:?}",
                invalid
            );
            assert!(
                read_host_key_strict(&invalid).is_err(),
                "read_host_key_strict must reject directory-like path {:?}",
                invalid
            );
        }

        // Plain filename inside directory remains valid.
        let valid = tmp.path().join("host");
        write_host_key_strict(&valid, b"valid-host").unwrap();
        assert_eq!(
            read_host_key_strict(&valid).unwrap().as_deref(),
            Some("valid-host")
        );
    }
}
