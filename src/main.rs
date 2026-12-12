use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use russh::keys::{Algorithm, PrivateKey};
use russh::{MethodKind, MethodSet};
use tracing::{error, info};

use vsock_sshd::{platform, server, sftp_worker, transport};

const USAGE: &str = "\
vsock-sshd — minimal VM SSH/SFTP server (inetd / systemd vsock stdio mode)

USAGE:
    vsock-sshd [-i] [--host-key <PATH>] [--authorized-keys <PATH>]
    vsock-sshd --internal-sftp

OPTIONS:
    -i, --inetd           Run single SSH session over stdin/stdout (default)
    --host-key <PATH>     Path to OpenSSH Ed25519 host private key
    --authorized-keys <PATH> Path to OpenSSH authorized_keys file
    --internal-sftp       Run unprivileged SFTP v3 worker over stdin/stdout
    -h, --help            Print help
";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Daemon {
        host_key: PathBuf,
        authorized_keys: Option<PathBuf>,
    },
    InternalSftp,
    Help,
}

fn parse_args_from<I, S>(iter: I) -> Result<Mode>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut host_key: Option<PathBuf> = None;
    let mut authorized_keys: Option<PathBuf> = None;
    let mut args = iter.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_ref() {
            "--internal-sftp" => return Ok(Mode::InternalSftp),
            "-i" | "--inetd" => {}
            "--host-key" => {
                let p = args.next().context("--host-key requires a path argument")?;
                host_key = Some(PathBuf::from(p.as_ref()));
            }
            "--authorized-keys" => {
                let p = args
                    .next()
                    .context("--authorized-keys requires a path argument")?;
                authorized_keys = Some(PathBuf::from(p.as_ref()));
            }
            "-h" | "--help" => return Ok(Mode::Help),
            other => bail!("unknown argument: {other}\n\n{USAGE}"),
        }
    }

    Ok(Mode::Daemon {
        host_key: host_key.unwrap_or_else(platform::default_host_key_path),
        authorized_keys,
    })
}

fn main() -> Result<()> {
    match parse_args_from(std::env::args().skip(1))? {
        Mode::Help => {
            eprint!("{USAGE}");
            Ok(())
        }

        // Unprivileged worker mode: never loads host keys or runs SSH; serves SFTP v3
        // via russh-sftp over stdio under the already-impersonated OS user credentials.
        Mode::InternalSftp => sftp_worker::run(),

        // Privileged inetd / systemd-vsock daemon mode (one process per connection).
        Mode::Daemon {
            host_key,
            authorized_keys,
        } => {
            // Log exclusively to stderr so stdout remains a clean binary SSH stream.
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();

            let prepared_stream = transport::StdioTransport::prepare_from_stdio()
                .context("failed to initialize stdio/vsock transport")?;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .build()
                .context("failed to build tokio runtime")?;

            rt.block_on(run_daemon(host_key, authorized_keys, prepared_stream))
        }
    }
}

async fn run_daemon(
    host_key_path: PathBuf,
    authorized_keys_path: Option<PathBuf>,
    prepared_stream: transport::PreparedStdioTransport,
) -> Result<()> {
    let host_key = load_or_create_host_key(&host_key_path)
        .with_context(|| format!("failed to load host key at {}", host_key_path.display()))?;

    let config = russh::server::Config {
        server_id: russh::SshId::Standard("SSH-2.0-vsock-sshd".into()),
        keys: vec![host_key],
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        auth_rejection_time: Duration::from_millis(250),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(600)),
        max_auth_attempts: 6,
        ..Default::default()
    };

    let stream = transport::StdioTransport::from_prepared(prepared_stream)
        .context("failed to initialize stdio/vsock transport")?;

    info!("starting vsock-sshd session on stdio transport");

    let handler = server::SshSession::with_authorized_keys(authorized_keys_path);
    match russh::server::run_stream(Arc::new(config), stream, handler).await {
        Ok(session) => {
            if let Err(err) = session.await {
                error!(error = %err, "ssh session terminated with error");
            }
        }
        Err(err) => {
            error!(error = %err, "ssh handshake failed");
        }
    }

    Ok(())
}

fn is_already_exists_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
    })
}

fn load_or_create_host_key(path: &Path) -> Result<PrivateKey> {
    if let Some(pem) = platform::read_host_key_strict(path)? {
        return PrivateKey::from_openssh(&pem).context("invalid OpenSSH host key");
    }

    info!(path = %path.display(), "generating new Ed25519 host key");
    let mut rng = rand::rng();
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
        .context("failed to generate Ed25519 host key")?;
    let pem = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .context("failed to encode host key")?;

    match platform::write_host_key_strict(path, pem.as_bytes()) {
        Ok(()) => Ok(key),
        Err(err) if is_already_exists_error(&err) => {
            let existing_pem = platform::read_host_key_strict(path)?.with_context(|| {
                format!(
                    "host key {} missing after concurrent creation",
                    path.display()
                )
            })?;
            PrivateKey::from_openssh(&existing_pem).context("invalid OpenSSH host key")
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_and_inetd_modes() {
        assert_eq!(
            parse_args_from::<[&str; 0], _>([]).unwrap(),
            Mode::Daemon {
                host_key: platform::default_host_key_path(),
                authorized_keys: None,
            }
        );
        assert_eq!(
            parse_args_from(["-i", "--host-key", "/tmp/host_key"]).unwrap(),
            Mode::Daemon {
                host_key: PathBuf::from("/tmp/host_key"),
                authorized_keys: None,
            }
        );
        assert_eq!(
            parse_args_from([
                "-i",
                "--host-key",
                "/tmp/host_key",
                "--authorized-keys",
                "/tmp/auth_keys"
            ])
            .unwrap(),
            Mode::Daemon {
                host_key: PathBuf::from("/tmp/host_key"),
                authorized_keys: Some(PathBuf::from("/tmp/auth_keys")),
            }
        );
    }

    #[test]
    fn parses_internal_sftp_and_help_flags() {
        assert_eq!(
            parse_args_from(["--internal-sftp"]).unwrap(),
            Mode::InternalSftp
        );
        assert_eq!(parse_args_from(["--help"]).unwrap(), Mode::Help);
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert!(parse_args_from(["--host-key"]).is_err());
        assert!(parse_args_from(["--unknown-flag"]).is_err());
    }

    fn host_key_test_dir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        tmp
    }

    #[test]
    fn load_or_create_host_key_persists_and_reloads_same_key() {
        let tmp = host_key_test_dir();
        let key_path = tmp.path().join("keys").join("ssh_host_ed25519_key");

        let first = load_or_create_host_key(&key_path).unwrap();
        let second = load_or_create_host_key(&key_path).unwrap();
        assert_eq!(
            first.public_key().to_openssh().unwrap(),
            second.public_key().to_openssh().unwrap()
        );
    }

    #[test]
    fn load_or_create_host_key_fails_closed_on_malformed_without_regenerating() {
        let tmp = host_key_test_dir();
        let bad_key = tmp.path().join("keys").join("bad_host_key");
        platform::write_host_key_strict(&bad_key, b"corrupt-pem-data").unwrap();

        assert!(load_or_create_host_key(&bad_key).is_err());
        assert_eq!(std::fs::read(&bad_key).unwrap(), b"corrupt-pem-data");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

            let valid_key = tmp.path().join("keys").join("weak_perms_key");
            let original = load_or_create_host_key(&valid_key).unwrap();
            let original_bytes = std::fs::read(&valid_key).unwrap();

            std::fs::set_permissions(&valid_key, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create_host_key(&valid_key).is_err());
            assert_eq!(std::fs::read(&valid_key).unwrap(), original_bytes);
            assert_eq!(std::fs::metadata(&valid_key).unwrap().mode() & 0o777, 0o644);

            std::fs::set_permissions(&valid_key, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                load_or_create_host_key(&valid_key)
                    .unwrap()
                    .public_key()
                    .to_openssh()
                    .unwrap(),
                original.public_key().to_openssh().unwrap()
            );

            let sym_key = tmp.path().join("keys").join("sym_host_key");
            symlink(&valid_key, &sym_key).unwrap();
            assert!(load_or_create_host_key(&sym_key).is_err());
        }
    }

    #[test]
    fn load_or_create_host_key_concurrent_threads_agree_on_identical_key() {
        let tmp = host_key_test_dir();
        let key_path = Arc::new(tmp.path().join("concurrent").join("ssh_host_ed25519_key"));
        let workers = 8usize;
        let barrier = Arc::new(std::sync::Barrier::new(workers));

        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let p = Arc::clone(&key_path);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    load_or_create_host_key(&p)
                        .unwrap()
                        .public_key()
                        .to_openssh()
                        .unwrap()
                })
            })
            .collect();

        let keys: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for k in &keys[1..] {
            assert_eq!(k, &keys[0]);
        }
    }
}
