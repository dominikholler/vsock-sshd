# vsock-sshd

> [!WARNING]
> **Experimental / Playground Project — Not Intended for Real or Production Use**
>
> This repository is an early-stage experimental playground built to explore minimal VM-only SSH/SFTP over `virtio-vsock` and OS privilege separation. It has **not** been security-audited, hardened, or battle-tested, and **must not be used in production or on systems holding sensitive data**. While the goal may be to evolve it toward production readiness in the future, treat it strictly as a prototype for now.

Minimal cross-platform Rust SSH-2 & SFTP v3 server designed exclusively for Linux and Windows virtual machines over `virtio-vsock`.

## Core Design

- **Transport-agnostic stdio (`sshd -i` / systemd socket activation)**:
  - **Linux**: Uses systemd `ListenStream=vsock::22` + `Accept=yes` + `StandardInput=socket` / `StandardOutput=socket`. `StdioTransport` detects `S_ISSOCK` on fd 0, duplicates it with `FD_CLOEXEC`, and drives non-blocking `AF_VSOCK` I/O via `AsyncFd`.
  - **Windows**: Runs in `sshd -i` mode reading/writing binary SSH frames over redirected stdin/stdout handles, ready to be spawned by any vsock listener or host-guest bridge.
- **Public-key authentication only**: Password, keyboard-interactive, and `none` methods are rejected (`MethodKind::PublicKey` only). Authenticates strictly against OS accounts and strictly permission-checked `authorized_keys`.
- **Non-interactive execution only**: Rejects PTY, interactive shells, X11, and TCP forwarding. Supports `exec` commands and the `sftp` subsystem.
- **Strict OS Impersonation & Privilege-Separated Internal SFTP Worker**:
  - Never executes user commands or serves SFTP filesystem operations inside the privileged daemon process (`root` / `NT AUTHORITY\SYSTEM`).
  - Spawns `<current_exe> --internal-sftp` under the authenticated user's OS credentials so the Linux/Windows kernel enforces every file open, stat, read, write, and directory traversal:
    - **Linux**: `initgroups` -> `setresgid` -> `setresuid` -> `prctl(PR_SET_NO_NEW_PRIVS, 1)` (on SFTP worker) -> mandatory credential verification before `execve`.
    - **Windows**: Passwordless LSA S4U2Self (`LsaLogonUser` with `MSV1_0_S4U_LOGON`) -> `DuplicateTokenEx(TokenPrimary)` -> `CreateEnvironmentBlock` -> `CreateProcessAsUserW` (fail-closed; never falls back to `SYSTEM`).

## Building

```bash
# Linux guest
cargo build --release

# Windows guest (native MSVC or cross-compile)
cargo build --release --target x86_64-pc-windows-msvc

# Run unit & in-memory SSH/SFTP integration tests (no root/SYSTEM required)
cargo test
```

## Linux Deployment (systemd)

```bash
sudo install -m 0755 target/release/vsock-sshd /usr/local/sbin/vsock-sshd
sudo install -m 0644 deploy/systemd/vsock-sshd.socket /etc/systemd/system/
sudo install -m 0644 deploy/systemd/vsock-sshd@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vsock-sshd.socket
```

Connect from the host (`systemd-ssh-proxy` or `socat`):

```bash
# Host with systemd-ssh-proxy
ssh user@vsock/3 "uname -a"
sftp user@vsock/3

# Generic host with socat
ssh -o ProxyCommand="socat - VSOCK-CONNECT:3:22" user@vm "id"
sftp -o ProxyCommand="socat - VSOCK-CONNECT:3:22" user@vm
```

## Windows Usage (`sshd -i` Mode)

Run your vsock transport proxy as `NT AUTHORITY\SYSTEM` (required for `LsaLogonUser` S4U2Self + `CreateProcessAsUserW`), spawning per incoming vsock connection with inherited stdin/stdout pipes:

```powershell
"C:\Program Files\vsock-sshd\vsock-sshd.exe" -i --host-key "C:\ProgramData\vsock-sshd\ssh_host_ed25519_key"
```

Authorized keys follow OpenSSH-Win32 strict paths:
- Administrators: `%ProgramData%\ssh\administrators_authorized_keys` (owned by `SYSTEM` or `Administrators`)
- Standard users: `<ProfileDir>\.ssh\authorized_keys` (owned by the user, `SYSTEM`, or `Administrators`)

## Authorized Keys Configuration

By default, authorized keys follow standard OpenSSH locations:
- **Linux**: `<home>/.ssh/authorized_keys` (`<home>`, `.ssh`, and `authorized_keys` must all be owned by the user or root, without symlinks or group/world-writable permissions).
- **Windows**:
  - Administrators: `%ProgramData%\ssh\administrators_authorized_keys` (owned by `SYSTEM` or `Administrators`, DACL grants no write rights to untrusted principals).
  - Standard users: `<ProfileDir>\.ssh\authorized_keys` (owned by the user, `SYSTEM`, or `Administrators`, DACL grants no write rights to untrusted principals).

A custom location can be specified explicitly via `--authorized-keys <PATH>` (note: `VSOCK_SSHD_AUTHORIZED_KEYS` is no longer honored; operators migrating from that environment variable must pass `--authorized-keys <PATH>` explicitly so the daemon does not fall back to the default path):
- **Directory Mode**: If `<PATH>` is a directory, keys are looked up per-user with strict ownership and permission validation. This is the recommended mode for multi-user systems. On Linux, keys are read from `<PATH>/<username>`; on Windows, `<PATH>/<SID>` is checked first (required for qualified `DOMAIN\username` accounts to keep same-name accounts in different domains distinct) and unqualified usernames or UPNs without path separators (`\`/`/`/`:`) fall back to `<PATH>/<username>` for backwards compatibility. On both Linux and Windows, path components are traversed without following symlinks or reparse points and keys are opened relative to the verified directory handle; the target directory and user files must have trusted ownership and no write permissions for untrusted principals.
- **File Mode**: If `<PATH>` is a specific file, its parent directory and the file itself are traversed without following symlinks or reparse points and strictly validated (regular file, <= 1 MiB, no group/world-writable permissions on Unix, no untrusted DACL write rights on Windows). To enforce strict user isolation, a standalone file must be owned by the authenticating user (on Linux: `user.uid`; on Windows: the user's SID for standard users, or `SYSTEM`/`Administrators` for admin users). An unprivileged user cannot authenticate using a file owned by root or another user.

## Host Key Security & Upgrade Notes

On startup, `vsock-sshd` initializes the host private key (`--host-key`) fail-closed and never overwrites or follows symlinks/reparse points:
- **Linux**: Missing parent subdirectories are created with `0700` via `fchmodat2(AT_EMPTY_PATH)` on Linux `>= 6.6` (falling back to `/proc/self/fd` on older kernels when the process umask clears owner permissions) and published without modifying pre-existing parents such as `/etc`; existing host keys must be regular files (`<= 64 KiB`) owned by `root` or the effective UID with no group/world permissions (`mode & 0o077 == 0`) in a non-group/world-writable parent directory.
- **Windows**: Missing parent subdirectories and new host keys are created with a `SE_DACL_PROTECTED` ACL granting access strictly to `SYSTEM` and `Administrators` (plus the current process user in non-SYSTEM runs), blocking permissive inheritance from `%ProgramData%`. Existing host keys created under older versions with inherited `%ProgramData%` permissions (`BUILTIN\Users` read/write) fail closed at startup rather than being auto-migrated:
  - **Cleanest recovery (rotates server host identity)**: if the parent directory is trusted and only the key file failed ACL verification, delete `ssh_host_ed25519_key`; if the parent directory itself failed ACL verification, either repair its owner/ACL below or—only if it is dedicated to `vsock-sshd` (e.g. `C:\ProgramData\vsock-sshd`, never a shared directory like `C:\ProgramData`)—remove the dedicated directory so `vsock-sshd` recreates both with protected ACLs and a fresh key on restart (`SSH clients will observe a new host key`; do not delete only the key file while keeping an unsafe parent directory).
  - **Preserving an existing verified key**: confirm no untrusted local principal accessed or wrote the key, fix owner to `SYSTEM`/`Administrators`, protect the parent directory and remove both inherited and explicit untrusted grants (e.g. `BUILTIN\Users` / `S-1-5-32-545`), then reset or harden the key file ACL:
    ```powershell
    icacls "C:\ProgramData\vsock-sshd" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /remove "*S-1-5-32-545"
    icacls "C:\ProgramData\vsock-sshd\ssh_host_ed25519_key" /reset
    ```
