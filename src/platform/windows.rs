use std::ffi::{c_void, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use windows_sys::core::BOOL;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileDispositionInformation, FileRenameInformation, NtCreateFile, NtOpenFile,
    NtSetInformationFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, RtlNtStatusToDosError, SetHandleInformation, FALSE,
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LUID, NTSTATUS, OBJ_CASE_INSENSITIVE,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, TRUE,
    UNICODE_STRING,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0,
    MAX_PREFERRED_LENGTH,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaConnectUntrusted, LsaDeregisterLogonProcess, LsaFreeReturnBuffer, LsaLogonUser,
    LsaLookupAuthenticationPackage, LsaRegisterLogonProcess, MsV1_0S4ULogon, LSA_STRING,
    MSV1_0_S4U_LOGON, MSV1_0_S4U_LOGON_FLAG_CHECK_LOGONHOURS, SECURITY_LOGON_TYPE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AddAccessAllowedAce, AddAccessAllowedAceEx, CopySid, CreateWellKnownSid, DuplicateTokenEx,
    EqualSid, GetAce, GetLengthSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, IsWellKnownSid, LookupAccountNameW, SecurityImpersonation,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TokenPrimary, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PSID, QUOTA_LIMITS, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SE_DACL_PROTECTED, SID_NAME_USE, TOKEN_ALL_ACCESS, TOKEN_QUERY, TOKEN_SOURCE, TOKEN_USER,
    WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::Environment::{
    CreateEnvironmentBlock, DestroyEnvironmentBlock, ExpandEnvironmentStringsW,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, INFINITE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::{current_exe_path, SpawnedChild};

const MAX_AUTHORIZED_KEYS_BYTES: u64 = 1024 * 1024;
const MAX_HOST_KEY_BYTES: u64 = 64 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const WRITE_PERMS: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0010 // FILE_WRITE_EA
    | 0x0040 // FILE_DELETE_CHILD
    | 0x0100 // FILE_WRITE_ATTRIBUTES
    | 0x00010000 // DELETE
    | 0x00040000 // WRITE_DAC
    | 0x00080000 // WRITE_OWNER
    | 0x40000000 // GENERIC_WRITE
    | 0x10000000; // GENERIC_ALL
static HOST_KEY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct OsUser {
    pub username: String,
    pub domain: String,
    pub sid_bytes: Vec<u8>,
    pub sid_string: String,
    pub home: PathBuf,
    pub is_admin: bool,
}

pub fn default_host_key_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("vsock-sshd").join("ssh_host_ed25519_key")
}

fn ntstatus_to_io_error(status: NTSTATUS) -> io::Error {
    let win32 = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(win32 as i32)
}

fn validate_single_component(name: &OsStr) -> Result<Vec<u16>> {
    let wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || wide.contains(&0)
        || wide.contains(&(b'\\' as u16))
        || wide.contains(&(b'/' as u16))
        || wide.contains(&(b':' as u16))
    {
        bail!("invalid path component '{}'", name.to_string_lossy());
    }
    Ok(wide)
}

fn well_known_sid_bytes(kind: WELL_KNOWN_SID_TYPE) -> Result<[u8; 68]> {
    let mut sid = [0u8; 68];
    let mut size = sid.len() as u32;
    if unsafe { CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr() as PSID, &mut size) } == FALSE
    {
        bail!(
            "CreateWellKnownSid({kind}) failed with Win32 error {}",
            unsafe { GetLastError() }
        );
    }
    Ok(sid)
}

fn current_process_non_privileged_sid() -> Result<Option<Vec<u8>>> {
    let mut raw_token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == FALSE {
        bail!("OpenProcessToken failed with Win32 error {}", unsafe {
            GetLastError()
        });
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token as _) };

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenUser,
            null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 {
        bail!(
            "GetTokenInformation(TokenUser) length query failed with Win32 error {}",
            unsafe { GetLastError() }
        );
    }

    let mut buf = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == FALSE
    {
        bail!(
            "GetTokenInformation(TokenUser) failed with Win32 error {}",
            unsafe { GetLastError() }
        );
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let sid_ptr = token_user.User.Sid;
    let already_builtin_admin_or_system = unsafe {
        IsWellKnownSid(sid_ptr, WinLocalSystemSid) != FALSE
            || IsWellKnownSid(sid_ptr, WinBuiltinAdministratorsSid) != FALSE
    };
    if already_builtin_admin_or_system {
        return Ok(None);
    }

    let sid_len = unsafe { GetLengthSid(sid_ptr) };
    if sid_len == 0 {
        bail!("GetLengthSid returned 0 for current process user SID");
    }
    let mut sid_copy = vec![0u8; sid_len as usize];
    if unsafe { CopySid(sid_len, sid_copy.as_mut_ptr() as PSID, sid_ptr) } == FALSE {
        bail!("CopySid failed with Win32 error {}", unsafe {
            GetLastError()
        });
    }
    Ok(Some(sid_copy))
}

struct HostKeySecurity {
    _acl_buf: Vec<u32>,
    sd: SECURITY_DESCRIPTOR,
}

/// Build an explicit `SE_DACL_PROTECTED` security descriptor granting access strictly
/// to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` (plus the current process
/// user when running non-SYSTEM tests/dev).
fn build_host_key_security(for_dir: bool) -> Result<HostKeySecurity> {
    let system_sid = well_known_sid_bytes(WinLocalSystemSid)?;
    let admins_sid = well_known_sid_bytes(WinBuiltinAdministratorsSid)?;
    let proc_user_sid = current_process_non_privileged_sid()?;

    let mut acl_buf = vec![0u32; 256];
    let acl = acl_buf.as_mut_ptr().cast::<ACL>();
    if unsafe {
        InitializeAcl(
            acl,
            std::mem::size_of_val(acl_buf.as_slice()) as u32,
            ACL_REVISION,
        )
    } == FALSE
    {
        bail!("InitializeAcl failed with Win32 error {}", unsafe {
            GetLastError()
        });
    }

    let ace_flags = if for_dir {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    let add_ace = |sid: PSID| -> Result<()> {
        let ok = if ace_flags == 0 {
            unsafe { AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) }
        } else {
            unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, ace_flags, FILE_ALL_ACCESS, sid) }
        };
        if ok == FALSE {
            bail!("AddAccessAllowedAce failed with Win32 error {}", unsafe {
                GetLastError()
            });
        }
        Ok(())
    };

    add_ace(system_sid.as_ptr() as PSID)?;
    add_ace(admins_sid.as_ptr() as PSID)?;
    if let Some(ref user_sid) = proc_user_sid {
        add_ace(user_sid.as_ptr() as PSID)?;
    }

    let mut sd = SECURITY_DESCRIPTOR::default();
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    if unsafe {
        InitializeSecurityDescriptor(
            std::ptr::addr_of_mut!(sd).cast(),
            SECURITY_DESCRIPTOR_REVISION,
        )
    } == FALSE
    {
        bail!(
            "InitializeSecurityDescriptor failed with Win32 error {}",
            unsafe { GetLastError() }
        );
    }
    if unsafe { SetSecurityDescriptorDacl(std::ptr::addr_of_mut!(sd).cast(), TRUE, acl, FALSE) }
        == FALSE
    {
        bail!(
            "SetSecurityDescriptorDacl failed with Win32 error {}",
            unsafe { GetLastError() }
        );
    }
    if unsafe {
        SetSecurityDescriptorControl(
            std::ptr::addr_of_mut!(sd).cast(),
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        )
    } == FALSE
    {
        bail!(
            "SetSecurityDescriptorControl failed with Win32 error {}",
            unsafe { GetLastError() }
        );
    }

    Ok(HostKeySecurity {
        _acl_buf: acl_buf,
        sd,
    })
}

fn split_windows_root_and_components(path: &Path) -> Result<(PathBuf, Vec<&OsStr>)> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("parent directory traversal ('..') is not permitted in path");
    }

    let mut components = path.components().peekable();
    let mut root_path = PathBuf::new();
    while let Some(comp) = components.peek() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                root_path.push(comp.as_os_str());
                components.next();
            }
            _ => break,
        }
    }

    if !root_path.as_os_str().is_empty() && !path.has_root() {
        bail!(
            "drive-relative paths without a root directory are not permitted: {}",
            path.display()
        );
    }

    let normal_components: Vec<&OsStr> = components
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name),
            Component::CurDir
            | Component::ParentDir
            | Component::Prefix(_)
            | Component::RootDir => None,
        })
        .collect();

    Ok((root_path, normal_components))
}

fn open_root_dir_no_reparse(root_path: &Path, access: u32) -> Result<Option<File>> {
    let start_path = if root_path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root_path
    };
    let dir = match OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(start_path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if root_path.as_os_str().is_empty()
        && (dir.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        bail!(
            "directory {} is a reparse point (refused)",
            start_path.display()
        );
    }
    Ok(Some(dir))
}

fn create_subdir_no_reparse_protected(
    parent_dir: &File,
    name: &OsStr,
    desired_access: u32,
    dir_sec: &HostKeySecurity,
) -> Result<File> {
    let mut wide = validate_single_component(name)?;
    let byte_len =
        u16::try_from(wide.len() * 2).context("path component exceeds UNICODE_STRING limit")?;
    let unicode_name = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: wide.as_mut_ptr(),
    };
    let obj_attr = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent_dir.as_raw_handle() as HANDLE,
        ObjectName: &unicode_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::addr_of!(dir_sec.sd).cast(),
        SecurityQualityOfService: null(),
    };

    let mut handle: HANDLE = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &obj_attr,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status >= 0 {
        let dir = unsafe { File::from_raw_handle(handle as _) };
        let meta = dir.metadata()?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "created directory '{}' is a reparse point (refused)",
                name.to_string_lossy()
            );
        }
        return Ok(dir);
    }

    if status == STATUS_OBJECT_NAME_COLLISION {
        return open_child_no_reparse(parent_dir, name, true, desired_access)?.with_context(|| {
            format!(
                "directory '{}' vanished concurrently",
                name.to_string_lossy()
            )
        });
    }

    Err(ntstatus_to_io_error(status)).with_context(|| {
        format!(
            "failed to create directory '{}' with protected ACL",
            name.to_string_lossy()
        )
    })
}

fn ensure_host_key_dir_no_reparse(parent: &Path, proc_user_sid: Option<&[u8]>) -> Result<File> {
    let (root_path, normal_components) = split_windows_root_and_components(parent)?;
    let final_access = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let traverse_access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let root_access = if normal_components.is_empty() {
        final_access
    } else {
        traverse_access
    };

    let mut current_dir = open_root_dir_no_reparse(&root_path, root_access)?
        .with_context(|| format!("root directory {} not found", parent.display()))?;
    let mut parent_of_current: Option<(File, &OsStr)> = None;

    let owner_policy = OwnerPolicy::SystemOrAdmins {
        allow_trusted_sid: true,
    };
    let mut dir_sec: Option<HostKeySecurity> = None;
    for (idx, name) in normal_components.iter().enumerate() {
        let access = if idx + 1 == normal_components.len() {
            final_access
        } else {
            traverse_access
        };
        if let Some(existing) = open_child_no_reparse(&current_dir, name, true, access)? {
            parent_of_current = Some((current_dir, name));
            current_dir = existing;
        } else {
            // Inspect the immediate containing directory's owner and DACL (including
            // FILE_DELETE_CHILD) before creating a missing subdirectory, without requiring
            // READ_CONTROL or FILE_LIST_DIRECTORY on traversed shared ancestors.
            let verified_parent = match &parent_of_current {
                Some((grandparent, current_name)) => {
                    open_child_no_reparse(grandparent, current_name, true, final_access)?
                        .with_context(|| {
                            format!(
                                "containing directory '{}' vanished before child creation",
                                current_name.to_string_lossy()
                            )
                        })?
                }
                None => open_root_dir_no_reparse(&root_path, final_access)?.with_context(|| {
                    format!(
                        "root directory {} vanished before child creation",
                        parent.display()
                    )
                })?,
            };
            verify_handle_dacl_security_inner(
                verified_parent.as_raw_handle() as HANDLE,
                "host key containing directory",
                owner_policy,
                proc_user_sid,
                WRITE_PERMS,
                true,
            )?;
            if dir_sec.is_none() {
                dir_sec = Some(build_host_key_security(true)?);
            }
            let created = create_subdir_no_reparse_protected(
                &verified_parent,
                name,
                final_access,
                dir_sec.as_ref().expect("dir_sec initialized"),
            )?;
            parent_of_current = Some((verified_parent, name));
            current_dir = created;
        }
    }

    verify_handle_dacl_security(
        current_dir.as_raw_handle() as HANDLE,
        "host key parent directory",
        owner_policy,
        proc_user_sid,
        WRITE_PERMS,
    )?;
    Ok(current_dir)
}

fn create_exclusive_temp_host_key(
    parent_dir: &File,
    path: &Path,
    file_sec: &HostKeySecurity,
    mut next_name: impl FnMut(usize) -> String,
) -> Result<(OsString, File)> {
    const MAX_ATTEMPTS: usize = 16;
    for attempt in 0..MAX_ATTEMPTS {
        let tmp_name = next_name(attempt);
        let mut tmp_wide: Vec<u16> = tmp_name.encode_utf16().collect();
        let tmp_byte_len = u16::try_from(tmp_wide.len() * 2)
            .context("temp filename exceeds UNICODE_STRING limit")?;
        let tmp_unicode = UNICODE_STRING {
            Length: tmp_byte_len,
            MaximumLength: tmp_byte_len,
            Buffer: tmp_wide.as_mut_ptr(),
        };
        let tmp_obj_attr = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent_dir.as_raw_handle() as HANDLE,
            ObjectName: &tmp_unicode,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::addr_of!(file_sec.sd).cast(),
            SecurityQualityOfService: null(),
        };

        let mut tmp_handle: HANDLE = null_mut();
        let mut iosb = IO_STATUS_BLOCK::default();
        let create_status = unsafe {
            NtCreateFile(
                &mut tmp_handle,
                FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
                &tmp_obj_attr,
                &mut iosb,
                null(),
                FILE_ATTRIBUTE_NORMAL,
                0,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            )
        };
        if create_status >= 0 {
            return Ok((OsString::from(tmp_name), unsafe {
                File::from_raw_handle(tmp_handle as _)
            }));
        }
        let err = ntstatus_to_io_error(create_status);
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err)
                .with_context(|| format!("failed to create temp host key for {}", path.display()));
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

fn host_key_parent_and_name(path: &Path) -> Result<(&Path, &OsStr, Vec<u16>)> {
    let wide_full: Vec<u16> = path.as_os_str().encode_wide().collect();
    let ends_with_sep = wide_full.ends_with(&[b'/' as u16])
        || wide_full.ends_with(&[b'\\' as u16])
        || wide_full.ends_with(&[b'/' as u16, b'.' as u16])
        || wide_full.ends_with(&[b'\\' as u16, b'.' as u16])
        || wide_full.ends_with(&[b'/' as u16, b'.' as u16, b'.' as u16])
        || wide_full.ends_with(&[b'\\' as u16, b'.' as u16, b'.' as u16]);
    if wide_full.is_empty()
        || wide_full == [b'.' as u16]
        || wide_full == [b'.' as u16, b'.' as u16]
        || ends_with_sep
    {
        bail!("host key path must include a file name");
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("parent directory traversal ('..') is not permitted in host key paths");
    }
    let target_name = path
        .file_name()
        .context("host key path must include a file name")?;
    let target_wide = validate_single_component(target_name)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, target_name, target_wide))
}

/// Atomically publish a new host private key with a `SE_DACL_PROTECTED` ACL
/// (`SYSTEM` and `Administrators` only in service mode) via a same-directory temp
/// file and no-replace `NtSetInformationFile(FileRenameInformation)`, refusing
/// reparse points and never modifying pre-existing parent directories.
pub fn write_host_key_strict(path: &Path, pem: &[u8]) -> Result<()> {
    struct TempFileGuard {
        file: Option<File>,
        delete_on_drop: bool,
    }
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let file = self.file.take();
            if !self.delete_on_drop {
                return;
            }
            if let Some(target) = file {
                let disp = FILE_DISPOSITION_INFORMATION { DeleteFile: 1 };
                let mut iosb = IO_STATUS_BLOCK::default();
                unsafe {
                    NtSetInformationFile(
                        target.as_raw_handle() as HANDLE,
                        &mut iosb,
                        std::ptr::addr_of!(disp).cast(),
                        std::mem::size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
                        FileDispositionInformation,
                    );
                }
            }
        }
    }

    let (parent, target_name, target_wide) = host_key_parent_and_name(path)?;

    let proc_user_sid = current_process_non_privileged_sid()?;
    let parent_dir = ensure_host_key_dir_no_reparse(parent, proc_user_sid.as_deref())?;

    if open_child_no_reparse(
        &parent_dir,
        target_name,
        false,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
    )?
    .is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("host key {} already exists", path.display()),
        )
        .into());
    }

    let file_sec = build_host_key_security(false)?;
    let (_tmp_name, tmp_file) =
        create_exclusive_temp_host_key(&parent_dir, path, &file_sec, |_| {
            let seq = HOST_KEY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nonce: u64 = rand::random();
            format!(
                ".vsock-sshd-hostkey.tmp.{}.{seq}.{nonce:016x}",
                std::process::id()
            )
        })?;

    let mut guard = TempFileGuard {
        file: Some(tmp_file),
        delete_on_drop: true,
    };

    let tmp_file = guard.file.as_mut().expect("temp file open");
    tmp_file.write_all(pem)?;
    tmp_file.sync_all()?;
    let rename_handle = tmp_file.as_raw_handle() as HANDLE;

    let name_offset = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let target_bytes = target_wide.len() * 2;
    let payload_len = std::mem::size_of::<FILE_RENAME_INFORMATION>() + target_bytes;
    let mut rename_buf = vec![0u64; payload_len.div_ceil(8)];
    let base_ptr = rename_buf.as_mut_ptr().cast::<u8>();
    unsafe {
        let info = base_ptr.cast::<FILE_RENAME_INFORMATION>();
        (*info).Anonymous.ReplaceIfExists = 0;
        (*info).RootDirectory = parent_dir.as_raw_handle() as HANDLE;
        (*info).FileNameLength = target_bytes as u32;
        std::ptr::copy_nonoverlapping(
            target_wide.as_ptr(),
            base_ptr.add(name_offset).cast::<u16>(),
            target_wide.len(),
        );
    }

    let mut rename_iosb = IO_STATUS_BLOCK::default();
    let rename_status = unsafe {
        NtSetInformationFile(
            rename_handle,
            &mut rename_iosb,
            rename_buf.as_ptr().cast(),
            payload_len as u32,
            FileRenameInformation,
        )
    };
    if rename_status < 0 {
        return Err(ntstatus_to_io_error(rename_status))
            .with_context(|| format!("renaming temporary host key to {}", path.display()));
    }

    guard.delete_on_drop = false;
    drop(guard);
    Ok(())
}

fn legacy_host_key_acl_context(failed_path: &Path, is_parent: bool) -> String {
    if is_parent {
        format!(
            "host key parent directory {} failed strict ACL verification (fix owner/ACLs directly on `{}` and remove explicit or inherited untrusted grants, e.g. `icacls \"{}\" /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" /remove *S-1-5-32-545`, or remove and recreate the directory on restart only if it is dedicated to vsock-sshd host keys — deleting any keys inside rotates the server host identity for clients; do not delete only the key file while the parent remains untrusted)",
            failed_path.display(),
            failed_path.display(),
            failed_path.display()
        )
    } else {
        format!(
            "host key file {} failed strict ACL verification (if an untrusted principal may have read this private key, delete and rotate it on restart — note this changes the server host identity for clients — otherwise verify provenance, fix owner/ACLs directly on `{}`, and remove both inherited and explicit untrusted grants, e.g. `icacls \"{}\" /inheritance:r /grant:r \"*S-1-5-18:F\" \"*S-1-5-32-544:F\" /remove *S-1-5-32-545` or `/reset` after locking down the parent directory)",
            failed_path.display(),
            failed_path.display(),
            failed_path.display()
        )
    }
}

fn open_child_no_reparse_retry_sharing_with_budget(
    dir: &File,
    name: &OsStr,
    desired_access: u32,
    max_attempts: usize,
    retry_delay: std::time::Duration,
) -> Result<Option<File>> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let mut attempt = 0usize;
    loop {
        match open_child_no_reparse(dir, name, false, desired_access) {
            Ok(res) => return Ok(res),
            Err(err)
                if attempt + 1 < max_attempts
                    && err.chain().any(|c| {
                        c.downcast_ref::<io::Error>()
                            .is_some_and(|e| e.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
                    }) =>
            {
                attempt += 1;
                std::thread::sleep(retry_delay);
            }
            Err(err) => return Err(err),
        }
    }
}

fn open_child_no_reparse_retry_sharing(
    dir: &File,
    name: &OsStr,
    desired_access: u32,
) -> Result<Option<File>> {
    // Cover OS scheduling delays across the brief FileRenameInformation-to-close window
    // (~500 ms bounded wait) without masking sharing violations as Ok(None).
    open_child_no_reparse_retry_sharing_with_budget(
        dir,
        name,
        desired_access,
        100,
        std::time::Duration::from_millis(5),
    )
}

/// Open and validate an existing host private key fail-closed:
/// - Rejects reparse points on any path component.
/// - Requires immediate parent directory to have trusted owner and no untrusted write ACE.
/// - Requires regular file, trusted owner, no untrusted access ACE (including read), and <= 64 KiB.
/// - Returns `Ok(None)` if the key (or its parent directory) does not exist yet.
pub fn read_host_key_strict(path: &Path) -> Result<Option<String>> {
    let (parent, target_name, _) = host_key_parent_and_name(path)?;

    match std::fs::symlink_metadata(path) {
        Ok(m) if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 => {
            bail!(
                "host key path {} is a reparse point (refused)",
                path.display()
            );
        }
        Ok(_) | Err(_) => {}
    }

    let Some(parent_dir) = open_dir_no_reparse(parent, true)? else {
        return Ok(None);
    };
    let proc_user_sid = current_process_non_privileged_sid()?;
    let owner_policy = OwnerPolicy::SystemOrAdmins {
        allow_trusted_sid: true,
    };
    verify_handle_dacl_security(
        parent_dir.as_raw_handle() as HANDLE,
        "host key parent directory",
        owner_policy,
        proc_user_sid.as_deref(),
        WRITE_PERMS,
    )
    .with_context(|| legacy_host_key_acl_context(parent, true))?;

    let Some(file) = open_child_no_reparse_retry_sharing(
        &parent_dir,
        target_name,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
    )?
    else {
        return Ok(None);
    };

    let meta = file.metadata()?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("host key {} is a reparse point (refused)", path.display());
    }
    if !meta.is_file() {
        bail!("host key {} is not a regular file", path.display());
    }
    if meta.len() > MAX_HOST_KEY_BYTES {
        bail!("host key {} exceeds 64 KiB limit", path.display());
    }

    verify_handle_dacl_security(
        file.as_raw_handle() as HANDLE,
        "host key",
        owner_policy,
        proc_user_sid.as_deref(),
        u32::MAX,
    )
    .with_context(|| legacy_host_key_acl_context(path, false))?;

    let mut contents = String::new();
    let mut reader = file.take(MAX_HOST_KEY_BYTES + 1);
    reader.read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_HOST_KEY_BYTES {
        bail!("host key {} exceeds 64 KiB limit", path.display());
    }
    Ok(Some(contents))
}

/// Resolve a Windows local or domain account via `LookupAccountNameW`,
/// check Administrators membership, and locate the user's profile directory.
pub fn lookup_user(username: &str) -> Result<Option<OsUser>> {
    if username.is_empty() || username.contains('\0') || username.contains('/') || username == ".."
    {
        return Ok(None);
    }

    let wide_name = to_wide(username);
    let mut sid_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_use: SID_NAME_USE = 0;

    unsafe {
        LookupAccountNameW(
            null(),
            wide_name.as_ptr(),
            null_mut(),
            &mut sid_len,
            null_mut(),
            &mut domain_len,
            &mut sid_use,
        );
    }
    if sid_len == 0 {
        return Ok(None);
    }

    let mut sid_bytes = vec![0u8; sid_len as usize];
    let mut domain_buf = vec![0u16; domain_len as usize];
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            wide_name.as_ptr(),
            sid_bytes.as_mut_ptr().cast(),
            &mut sid_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok == FALSE {
        return Ok(None);
    }

    let domain = from_wide_nul(&domain_buf);
    let sid_string = sid_to_string(sid_bytes.as_mut_ptr().cast())?;
    let account_name = username.rsplit('\\').next().unwrap_or(username);
    let home = lookup_profile_dir(&sid_string)
        .unwrap_or_else(|| PathBuf::from(format!(r"C:\Users\{account_name}")));
    let is_admin = is_local_administrator(username);

    Ok(Some(OsUser {
        username: username.to_owned(),
        domain,
        sid_bytes,
        sid_string,
        home,
        is_admin,
    }))
}

fn directory_mode_candidates(user: &OsUser) -> Vec<OsString> {
    let mut candidates = vec![OsString::from(&user.sid_string)];
    // Preserve backward compatibility only for separator-free short names or UPNs.
    // Qualified DOMAIN\user names must resolve strictly by SID to keep domains isolated.
    if !user.username.contains('\\')
        && !user.username.contains('/')
        && !user.username.contains(':')
        && user.username != ".."
        && user.username != "."
    {
        candidates.push(OsString::from(&user.username));
    }
    candidates
}

fn open_child_no_reparse(
    dir: &File,
    name: &OsStr,
    is_dir: bool,
    desired_access: u32,
) -> Result<Option<File>> {
    let mut wide = validate_single_component(name)?;
    let byte_len =
        u16::try_from(wide.len() * 2).context("path component exceeds UNICODE_STRING limit")?;
    let unicode_name = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: wide.as_mut_ptr(),
    };
    let obj_attr = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle() as HANDLE,
        ObjectName: &unicode_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let share_access = if is_dir {
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    } else {
        // Omit FILE_SHARE_WRITE so pre-existing or concurrent writers cannot bypass the DACL check.
        FILE_SHARE_READ | FILE_SHARE_DELETE
    };
    let open_options = FILE_OPEN_REPARSE_POINT
        | FILE_SYNCHRONOUS_IO_NONALERT
        | if is_dir {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE
        };

    let mut handle: HANDLE = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            desired_access,
            &obj_attr,
            &mut iosb,
            share_access,
            open_options,
        )
    };
    if status < 0 {
        if status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND {
            return Ok(None);
        }
        let win32 = unsafe { RtlNtStatusToDosError(status) };
        let err = io::Error::from_raw_os_error(win32 as i32);
        return Err(err).with_context(|| {
            format!(
                "failed to open '{}' without following reparse points",
                name.to_string_lossy()
            )
        });
    }

    let file = unsafe { File::from_raw_handle(handle as _) };
    let meta = file.metadata()?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!(
            "path component '{}' is a reparse point (refused)",
            name.to_string_lossy()
        );
    }
    Ok(Some(file))
}

fn open_dir_no_reparse(path: &Path, need_security_info: bool) -> Result<Option<File>> {
    let (root_path, normal_components) = split_windows_root_and_components(path)
        .map_err(|e| anyhow::anyhow!("{e} (in authorized_keys paths)"))?;

    let final_access = if need_security_info {
        READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    } else {
        FILE_READ_ATTRIBUTES | SYNCHRONIZE
    };
    let root_access = if normal_components.is_empty() {
        final_access
    } else {
        // Intermediate ancestors only need attribute inspection and relative traversal, not listing.
        FILE_READ_ATTRIBUTES | SYNCHRONIZE
    };

    let Some(mut current_dir) = open_root_dir_no_reparse(&root_path, root_access)? else {
        return Ok(None);
    };

    for (idx, name) in normal_components.iter().enumerate() {
        let access = if idx + 1 == normal_components.len() {
            final_access
        } else {
            FILE_READ_ATTRIBUTES | SYNCHRONIZE
        };
        let Some(next) = open_child_no_reparse(&current_dir, name, true, access)? else {
            return Ok(None);
        };
        current_dir = next;
    }
    Ok(Some(current_dir))
}

/// OpenSSH-Win32 strict `authorized_keys` resolution:
/// - Default: Administrators use `%ProgramData%\ssh\administrators_authorized_keys`
///   Standard users use `<ProfileDir>\.ssh\authorized_keys`
/// - Custom: If directory, `<dir>\<SID>` (or `<dir>\<username>` for unqualified accounts).
///   If file, must be owned by authenticating user (or admin).
///
/// Walks directories without following reparse points (symlinks/junctions), opens files relative
/// to the verified directory handle via `NtOpenFile`, and verifies owner SID and DACL write restrictions.
pub fn read_authorized_keys_strict(
    user: &OsUser,
    custom_path: Option<&Path>,
) -> Result<Option<String>> {
    let (dir_file, candidates, is_custom_file) = match custom_path {
        Some(p) => {
            let is_dir = match std::fs::symlink_metadata(p) {
                Ok(m) if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 => {
                    bail!(
                        "custom authorized_keys path {} is a reparse point",
                        p.display()
                    );
                }
                Ok(m) => m.is_dir(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            if is_dir {
                let dir_file = open_dir_no_reparse(p, true)?
                    .with_context(|| format!("custom directory {} not found", p.display()))?;
                verify_owner_sid(dir_file.as_raw_handle() as HANDLE, user, false)?;
                (dir_file, directory_mode_candidates(user), false)
            } else {
                let parent = p.parent().unwrap_or_else(|| Path::new("."));
                let parent_dir = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                let parent_file = open_dir_no_reparse(parent_dir, true)?.with_context(|| {
                    format!("parent directory {} not found", parent_dir.display())
                })?;
                verify_owner_sid(parent_file.as_raw_handle() as HANDLE, user, false)?;
                let file_name = p
                    .file_name()
                    .context("invalid custom authorized_keys file path")?;
                (parent_file, vec![file_name.to_os_string()], true)
            }
        }
        None => {
            let (dir_path, file_name) = if user.is_admin {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                (base.join("ssh"), "administrators_authorized_keys")
            } else {
                (user.home.join(".ssh"), "authorized_keys")
            };
            let Some(dir_file) = open_dir_no_reparse(&dir_path, false)? else {
                return Ok(None);
            };
            (dir_file, vec![OsString::from(file_name)], false)
        }
    };

    let mut file = None;
    for candidate in &candidates {
        if let Some(f) = open_child_no_reparse(
            &dir_file,
            candidate,
            false,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        )? {
            file = Some(f);
            break;
        }
    }
    let Some(file) = file else {
        return Ok(None);
    };

    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("authorized_keys is a reparse point (refused)");
    }
    if !meta.is_file() {
        bail!("authorized_keys is not a regular file");
    }
    if meta.len() > MAX_AUTHORIZED_KEYS_BYTES {
        bail!("authorized_keys exceeds 1 MiB limit");
    }

    verify_owner_sid(file.as_raw_handle() as HANDLE, user, is_custom_file)?;

    let mut contents = String::new();
    let mut reader = file.take(MAX_AUTHORIZED_KEYS_BYTES + 1);
    reader.read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_AUTHORIZED_KEYS_BYTES {
        bail!("authorized_keys exceeds 1 MiB limit");
    }
    Ok(Some(contents))
}

#[derive(Clone, Copy)]
enum OwnerPolicy {
    SystemOrAdmins { allow_trusted_sid: bool },
    TrustedSidOnly,
}

fn owner_policy_allows(
    is_system: bool,
    is_admins: bool,
    is_trusted_sid: bool,
    policy: OwnerPolicy,
) -> bool {
    match policy {
        OwnerPolicy::SystemOrAdmins { allow_trusted_sid } => {
            is_system || is_admins || (allow_trusted_sid && is_trusted_sid)
        }
        OwnerPolicy::TrustedSidOnly => is_trusted_sid,
    }
}

fn authorized_keys_owner_policy(is_admin: bool, is_custom_file: bool) -> OwnerPolicy {
    if is_custom_file {
        if is_admin {
            OwnerPolicy::SystemOrAdmins {
                allow_trusted_sid: false,
            }
        } else {
            OwnerPolicy::TrustedSidOnly
        }
    } else {
        OwnerPolicy::SystemOrAdmins {
            allow_trusted_sid: !is_admin,
        }
    }
}

fn verify_handle_dacl_security(
    handle: HANDLE,
    subject: &str,
    owner_policy: OwnerPolicy,
    trusted_sid: Option<&[u8]>,
    forbidden_untrusted_mask: u32,
) -> Result<()> {
    verify_handle_dacl_security_inner(
        handle,
        subject,
        owner_policy,
        trusted_sid,
        forbidden_untrusted_mask,
        false,
    )
}

fn verify_handle_dacl_security_inner(
    handle: HANDLE,
    subject: &str,
    owner_policy: OwnerPolicy,
    trusted_sid: Option<&[u8]>,
    forbidden_untrusted_mask: u32,
    allow_shared_append_for_system_owner: bool,
) -> Result<()> {
    struct SdGuard(*mut c_void);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    let mut owner_sid: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        bail!("GetSecurityInfo failed with Win32 error {rc}");
    }
    let _sd_guard = SdGuard(sd);

    let (owner_trusted, owner_is_system_or_admins) = unsafe {
        let is_system = IsWellKnownSid(owner_sid, WinLocalSystemSid) != FALSE;
        let is_admins = IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != FALSE;
        let is_extra =
            trusted_sid.is_some_and(|sid| EqualSid(owner_sid, sid.as_ptr() as PSID) != FALSE);
        (
            owner_policy_allows(is_system, is_admins, is_extra, owner_policy),
            is_system || is_admins,
        )
    };
    if !owner_trusted {
        bail!("{subject} owner SID is not trusted");
    }

    if dacl.is_null() {
        bail!("{subject} has NULL DACL (unrestricted write access)");
    }
    // Mirror Unix root-owned sticky directories (e.g. /tmp 1777) for shared system containers
    // such as %ProgramData% (SYSTEM/Administrators owner granting Users bare WD|AD 0x0002|0x0004):
    // allow adding a protected child while still forbidding FILE_DELETE_CHILD, DELETE,
    // WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL, and attribute/EA writes.
    let effective_forbidden_mask =
        if allow_shared_append_for_system_owner && owner_is_system_or_admins {
            forbidden_untrusted_mask & !(0x0002 | 0x0004)
        } else {
            forbidden_untrusted_mask
        };
    let acl = unsafe { &*dacl };
    for i in 0..acl.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        if unsafe { GetAce(dacl, i as u32, &mut ace_ptr) } == FALSE {
            bail!("GetAce failed to inspect DACL entry index {i}");
        }
        let ace_header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
        const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
        const ACCESS_DENIED_ACE_TYPE: u8 = 1;
        const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 17;
        const INHERIT_ONLY_ACE: u8 = 0x08;

        match ace_header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => {
                if (ace_header.AceFlags & INHERIT_ONLY_ACE) != 0 {
                    continue;
                }
                let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                if (ace.Mask & effective_forbidden_mask) != 0 {
                    let ace_sid = std::ptr::addr_of!(ace.SidStart) as PSID;
                    let ace_trusted = unsafe {
                        IsWellKnownSid(ace_sid, WinLocalSystemSid) != FALSE
                            || IsWellKnownSid(ace_sid, WinBuiltinAdministratorsSid) != FALSE
                            || trusted_sid
                                .is_some_and(|sid| EqualSid(ace_sid, sid.as_ptr() as PSID) != FALSE)
                    };
                    if !ace_trusted {
                        let sid_suffix = sid_to_string(ace_sid)
                            .map(|s| format!(" (SID {s})"))
                            .unwrap_or_default();
                        if forbidden_untrusted_mask == u32::MAX {
                            bail!(
                                "{subject} DACL grants access to untrusted principal{sid_suffix}"
                            );
                        } else {
                            bail!(
                                "{subject} DACL grants write access to untrusted principal{sid_suffix}"
                            );
                        }
                    }
                }
            }
            ACCESS_DENIED_ACE_TYPE | SYSTEM_MANDATORY_LABEL_ACE_TYPE => {}
            other => {
                // Reject conditional callback ACEs (e.g. ACCESS_ALLOWED_CALLBACK_ACE_TYPE = 9),
                // compound ACEs, or object ACEs fail-closed.
                bail!("{subject} DACL contains non-standard ACE type {other}");
            }
        }
    }

    Ok(())
}

fn verify_owner_sid(handle: HANDLE, user: &OsUser, is_custom_file: bool) -> Result<()> {
    let owner_policy = authorized_keys_owner_policy(user.is_admin, is_custom_file);
    verify_handle_dacl_security(
        handle,
        "authorized_keys",
        owner_policy,
        Some(&user.sid_bytes),
        WRITE_PERMS,
    )
}

pub fn spawn_exec(user: &OsUser, command: &str) -> Result<SpawnedChild> {
    let comspec = std::env::var_os("ComSpec")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
    let cmdline = format!("\"{}\" /C {}", comspec.display(), command);
    spawn_as_user(user, Some(&comspec), &cmdline)
}

pub fn spawn_internal_sftp(user: &OsUser) -> Result<SpawnedChild> {
    let exe = current_exe_path()?;
    let cmdline = format!("\"{}\" --internal-sftp", exe.display());
    spawn_as_user(user, Some(&exe), &cmdline)
}

/// Obtain a kernel primary access token for `user` without a password using
/// LSA S4U2Self (`MSV1_0_S4U_LOGON`), then spawn via `CreateProcessAsUserW`.
///
/// Requires the daemon service to run as `NT AUTHORITY\SYSTEM` (matching
/// OpenSSH-Win32). Strictly fail-closed: never falls back to SYSTEM.
fn spawn_as_user(user: &OsUser, application: Option<&Path>, cmdline: &str) -> Result<SpawnedChild> {
    let primary_token = acquire_s4u_primary_token(user)
        .context("strict Windows S4U2Self user token acquisition failed")?;

    let (stdin_child, stdin_parent) = create_pipe_pair(true)?;
    let (stdout_parent, stdout_child) = create_pipe_pair(false)?;
    let (stderr_parent, stderr_child) = create_pipe_pair(false)?;

    let mut env_block: *mut c_void = null_mut();
    unsafe {
        if CreateEnvironmentBlock(
            &mut env_block,
            primary_token.as_raw_handle() as HANDLE,
            FALSE,
        ) == FALSE
        {
            env_block = null_mut();
        }
    }

    let app_wide = application.map(to_wide);
    let mut cmd_wide = to_wide(cmdline);
    let cwd_wide = to_wide(&user.home);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = stdin_child.as_raw_handle() as HANDLE;
    si.hStdOutput = stdout_child.as_raw_handle() as HANDLE;
    si.hStdError = stderr_child.as_raw_handle() as HANDLE;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = CREATE_NO_WINDOW
        | if env_block.is_null() {
            0
        } else {
            CREATE_UNICODE_ENVIRONMENT
        };

    let created = unsafe {
        CreateProcessAsUserW(
            primary_token.as_raw_handle() as HANDLE,
            app_wide.as_ref().map_or(null(), |v| v.as_ptr()),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            TRUE,
            flags,
            env_block,
            cwd_wide.as_ptr(),
            &si,
            &mut pi,
        )
    };

    if !env_block.is_null() {
        unsafe { DestroyEnvironmentBlock(env_block) };
    }
    // Close child pipe ends & token handle in parent immediately.
    drop(stdin_child);
    drop(stdout_child);
    drop(stderr_child);
    drop(primary_token);

    if created == FALSE {
        let err = unsafe { GetLastError() };
        bail!("CreateProcessAsUserW failed with Win32 error {err}");
    }

    unsafe { CloseHandle(pi.hThread) };
    let proc_handle = unsafe { OwnedHandle::from_raw_handle(pi.hProcess as _) };

    let stdin_file = tokio::fs::File::from_std(std::fs::File::from(stdin_parent));
    let stdout_file = tokio::fs::File::from_std(std::fs::File::from(stdout_parent));
    let stderr_file = tokio::fs::File::from_std(std::fs::File::from(stderr_parent));

    let wait_fn = Box::pin(async move {
        tokio::task::spawn_blocking(move || unsafe {
            let h = proc_handle.as_raw_handle() as HANDLE;
            WaitForSingleObject(h, INFINITE);
            let mut code: u32 = 1;
            GetExitCodeProcess(h, &mut code);
            code
        })
        .await
        .unwrap_or(1)
    });

    Ok(SpawnedChild::new(
        Box::pin(stdin_file),
        Box::pin(stdout_file),
        Box::pin(stderr_file),
        wait_fn,
    ))
}

/// Passwordless OS logon via LSA S4U2Self (`MSV1_0_S4U_LOGON`), returning a
/// primary `HANDLE` token suitable for `CreateProcessAsUserW`.
fn acquire_s4u_primary_token(user: &OsUser) -> Result<OwnedHandle> {
    let mut lsa_handle: HANDLE = null_mut();
    let mut mode: u32 = 0;

    let proc_name = b"vsock-sshd";
    let lsa_proc = LSA_STRING {
        Length: proc_name.len() as u16,
        MaximumLength: proc_name.len() as u16,
        Buffer: proc_name.as_ptr() as *mut _,
    };

    let status: NTSTATUS =
        unsafe { LsaRegisterLogonProcess(&lsa_proc, &mut lsa_handle, &mut mode) };
    if status != 0 {
        // Fallback when TCB is held via service context without interactive logon registration.
        let status2 = unsafe { LsaConnectUntrusted(&mut lsa_handle) };
        if status2 != 0 {
            bail!("LsaRegisterLogonProcess/LsaConnectUntrusted failed: NTSTATUS 0x{status:08X}");
        }
    }

    let pkg_name = b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
    let lsa_pkg = LSA_STRING {
        Length: pkg_name.len() as u16,
        MaximumLength: pkg_name.len() as u16,
        Buffer: pkg_name.as_ptr() as *mut _,
    };

    let mut auth_pkg: u32 = 0;
    let status = unsafe { LsaLookupAuthenticationPackage(lsa_handle, &lsa_pkg, &mut auth_pkg) };
    if status != 0 {
        unsafe { LsaDeregisterLogonProcess(lsa_handle) };
        bail!("LsaLookupAuthenticationPackage failed: NTSTATUS 0x{status:08X}");
    }

    // Pack MSV1_0_S4U_LOGON + trailing UTF-16 user & domain strings into one contiguous buffer.
    let upn_wide: Vec<u16> = OsStr::new(&user.username).encode_wide().collect();
    let dom_wide: Vec<u16> = OsStr::new(&user.domain).encode_wide().collect();
    let hdr_size = std::mem::size_of::<MSV1_0_S4U_LOGON>();
    let upn_bytes = upn_wide.len() * 2;
    let dom_bytes = dom_wide.len() * 2;

    let mut buf = vec![0u8; hdr_size + upn_bytes + dom_bytes];
    let base_ptr = buf.as_mut_ptr();
    unsafe {
        let upn_ptr = base_ptr.add(hdr_size) as *mut u16;
        let dom_ptr = base_ptr.add(hdr_size + upn_bytes) as *mut u16;
        std::ptr::copy_nonoverlapping(upn_wide.as_ptr(), upn_ptr, upn_wide.len());
        std::ptr::copy_nonoverlapping(dom_wide.as_ptr(), dom_ptr, dom_wide.len());

        let s4u = &mut *(base_ptr as *mut MSV1_0_S4U_LOGON);
        s4u.MessageType = MsV1_0S4ULogon;
        s4u.Flags = MSV1_0_S4U_LOGON_FLAG_CHECK_LOGONHOURS;
        s4u.UserPrincipalName.Length = upn_bytes as u16;
        s4u.UserPrincipalName.MaximumLength = upn_bytes as u16;
        s4u.UserPrincipalName.Buffer = upn_ptr;
        s4u.DomainName.Length = dom_bytes as u16;
        s4u.DomainName.MaximumLength = dom_bytes as u16;
        s4u.DomainName.Buffer = dom_ptr;
    }

    let origin_name = b"vsock-sshd";
    let origin = LSA_STRING {
        Length: origin_name.len() as u16,
        MaximumLength: origin_name.len() as u16,
        Buffer: origin_name.as_ptr() as *mut _,
    };
    let token_source = TOKEN_SOURCE {
        SourceName: (*b"vsockssh").map(|b| b as i8),
        SourceIdentifier: LUID {
            LowPart: 1,
            HighPart: 0,
        },
    };

    let mut profile_buf: *mut c_void = null_mut();
    let mut profile_len: u32 = 0;
    let mut logon_id = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    let mut raw_token: HANDLE = null_mut();
    let mut quotas: QUOTA_LIMITS = unsafe { std::mem::zeroed() };
    let mut sub_status: NTSTATUS = 0;

    let status = unsafe {
        LsaLogonUser(
            lsa_handle,
            &origin,
            SECURITY_LOGON_TYPE::Network,
            auth_pkg,
            buf.as_ptr().cast(),
            buf.len() as u32,
            null(),
            &token_source,
            &mut profile_buf,
            &mut profile_len,
            &mut logon_id,
            &mut raw_token,
            &mut quotas,
            &mut sub_status,
        )
    };

    if !profile_buf.is_null() {
        unsafe { LsaFreeReturnBuffer(profile_buf) };
    }
    unsafe { LsaDeregisterLogonProcess(lsa_handle) };

    if status != 0 {
        bail!(
            "LsaLogonUser(MSV1_0_S4U_LOGON) failed: NTSTATUS 0x{status:08X} (sub 0x{sub_status:08X})"
        );
    }

    // Duplicate into a primary token required by CreateProcessAsUserW.
    let mut primary: HANDLE = null_mut();
    let dup_ok: BOOL = unsafe {
        DuplicateTokenEx(
            raw_token,
            TOKEN_ALL_ACCESS,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    };
    unsafe { CloseHandle(raw_token) };

    if dup_ok == FALSE || primary == INVALID_HANDLE_VALUE {
        bail!("DuplicateTokenEx failed with Win32 error {}", unsafe {
            GetLastError()
        });
    }

    Ok(unsafe { OwnedHandle::from_raw_handle(primary as _) })
}

/// Create an anonymous pipe where ONLY the child end is inheritable.
fn create_pipe_pair(child_is_read: bool) -> Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let mut read_h: HANDLE = null_mut();
    let mut write_h: HANDLE = null_mut();
    if unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) } == FALSE {
        bail!("CreatePipe failed");
    }

    let parent_h = if child_is_read { write_h } else { read_h };
    if unsafe { SetHandleInformation(parent_h, HANDLE_FLAG_INHERIT, 0) } == FALSE {
        unsafe {
            CloseHandle(read_h);
            CloseHandle(write_h);
        }
        bail!("SetHandleInformation failed");
    }

    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read_h as _),
            OwnedHandle::from_raw_handle(write_h as _),
        )
    })
}

fn is_local_administrator(username: &str) -> bool {
    let wide = to_wide(username);
    let mut buf: *mut u8 = null_mut();
    let mut entries: u32 = 0;
    let mut total: u32 = 0;

    let rc = unsafe {
        NetUserGetLocalGroups(
            null(),
            wide.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut entries,
            &mut total,
        )
    };
    if rc != 0 || buf.is_null() {
        return false;
    }

    let mut found = false;
    unsafe {
        let slice =
            std::slice::from_raw_parts(buf as *const LOCALGROUP_USERS_INFO_0, entries as usize);
        for item in slice {
            if !item.lgrui0_name.is_null() {
                let mut len = 0;
                while *item.lgrui0_name.add(len) != 0 {
                    len += 1;
                }
                let name = OsString::from_wide(std::slice::from_raw_parts(item.lgrui0_name, len))
                    .to_string_lossy()
                    .into_owned();
                if name.eq_ignore_ascii_case("Administrators") {
                    found = true;
                    break;
                }
            }
        }
        NetApiBufferFree(buf.cast());
    }
    found
}

fn lookup_profile_dir(sid_string: &str) -> Option<PathBuf> {
    let subkey = to_wide(format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid_string}"
    ));
    let value_name = to_wide("ProfileImagePath");

    let mut hkey: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return None;
    }

    let mut buf = vec![0u16; 512];
    let mut byte_len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            null_mut(),
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc != 0 {
        return None;
    }

    let mut expanded = vec![0u16; 1024];
    let n = unsafe {
        ExpandEnvironmentStringsW(buf.as_ptr(), expanded.as_mut_ptr(), expanded.len() as u32)
    };
    if n == 0 || n as usize > expanded.len() {
        return Some(PathBuf::from(from_wide_nul(&buf)));
    }
    Some(PathBuf::from(from_wide_nul(&expanded)))
}

fn sid_to_string(sid: PSID) -> Result<String> {
    let mut ptr: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut ptr) } == FALSE || ptr.is_null() {
        bail!("ConvertSidToStringSidW failed");
    }
    let s = unsafe {
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let res = OsString::from_wide(std::slice::from_raw_parts(ptr, len))
            .to_string_lossy()
            .into_owned();
        LocalFree(ptr.cast());
        res
    };
    Ok(s)
}

fn to_wide<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn from_wide_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
    use windows_sys::Win32::Security::{
        AddAce, GetSecurityDescriptorControl, WinBuiltinUsersSid, WinWorldSid,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_TRAVERSE;

    const GENERIC_READ: u32 = 0x80000000;
    const GENERIC_ALL: u32 = 0x10000000;
    const FILE_WRITE_DATA: u32 = 0x0002;

    fn get_test_user() -> OsUser {
        let candidate = std::env::var("USERNAME")
            .ok()
            .or_else(|| std::env::var("USER").ok());
        if let Some(ref name) = candidate {
            if let Ok(Some(u)) = lookup_user(name) {
                return u;
            }
        }
        for fallback in &["runneradmin", "SYSTEM", "Administrator"] {
            if let Ok(Some(u)) = lookup_user(fallback) {
                return u;
            }
        }
        panic!("could not find a valid test user via USERNAME, runneradmin, or Administrator");
    }

    fn init_acl(buf: &mut [u32]) -> *mut ACL {
        let acl = buf.as_mut_ptr().cast::<ACL>();
        let ok = unsafe { InitializeAcl(acl, std::mem::size_of_val(buf) as u32, ACL_REVISION) };
        assert_ne!(ok, 0, "InitializeAcl failed");
        acl
    }

    fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> [u8; 68] {
        well_known_sid_bytes(kind).unwrap()
    }

    fn set_protected_dacl(path: &Path, acl: *const ACL) {
        let wide = to_wide(path);
        let ret = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null_mut(),
            )
        };
        assert_eq!(
            ret, 0,
            "SetNamedSecurityInfoW failed with Win32 error {ret}"
        );
    }

    fn apply_trusted_inheritable_dacl(path: &Path, user: &OsUser) {
        let system_sid = well_known_sid(WinLocalSystemSid);
        let admins_sid = well_known_sid(WinBuiltinAdministratorsSid);

        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);
        let flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;

        for sid in [
            system_sid.as_ptr() as PSID,
            admins_sid.as_ptr() as PSID,
            user.sid_bytes.as_ptr() as PSID,
        ] {
            let ok = unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, flags, GENERIC_ALL, sid) };
            assert_ne!(ok, 0, "AddAccessAllowedAceEx failed");
        }

        set_protected_dacl(path, acl);
    }

    /// Create a tempdir with an explicit inheritable protected DACL (SYSTEM, Administrators, and
    /// `user`) so positive and size-limit tests do not depend on ambient runner `%TEMP%` ACLs.
    fn create_trusted_tempdir(user: &OsUser) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        apply_trusted_inheritable_dacl(tmp.path(), user);
        tmp
    }

    #[test]
    fn test_lookup_user_rejects_empty_and_nul() {
        assert!(lookup_user("").unwrap().is_none());
        assert!(lookup_user("user\0name").unwrap().is_none());
        assert!(lookup_user("bad/name").unwrap().is_none());
    }

    #[test]
    fn test_strict_authorized_keys_oversized_rejected() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("large_authorized_keys");
        let large_data = vec![b'A'; (MAX_AUTHORIZED_KEYS_BYTES + 10) as usize];
        std::fs::write(&file_path, large_data).unwrap();

        let res = read_authorized_keys_strict(&user, Some(&file_path));
        assert!(res.is_err(), "oversized keys file must be rejected");
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("exceeds 1 MiB limit"),
            "expected 1 MiB size limit error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_valid_roundtrip() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("custom_authorized_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        let content = read_authorized_keys_strict(&user, Some(&file_path))
            .expect("reading valid custom authorized_keys must succeed")
            .expect("custom authorized_keys content must be Some");
        assert!(content.contains("test"));
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_null_dacl() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("null_dacl_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        set_protected_dacl(&file_path, null());

        let res = read_authorized_keys_strict(&user, Some(&file_path));
        assert!(res.is_err(), "NULL DACL file must be rejected");
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("NULL DACL"),
            "expected NULL DACL error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_trusted_dacl_roundtrip() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("trusted_dacl_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);

        let add_ok = unsafe {
            AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                GENERIC_ALL,
                user.sid_bytes.as_ptr() as PSID,
            )
        };
        assert_ne!(add_ok, 0, "AddAccessAllowedAce failed");

        set_protected_dacl(&file_path, acl);

        let content = read_authorized_keys_strict(&user, Some(&file_path))
            .expect("reading custom authorized_keys with trusted DACL must succeed")
            .expect("content must be Some");
        assert!(content.contains("test"));
    }

    fn set_untrusted_world_write_dacl(path: &Path, user: &OsUser) {
        let world_sid = well_known_sid(WinWorldSid);

        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);

        // Ensure the trusted user can open the object so DACL inspection runs
        let add_user_ok = unsafe {
            AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                GENERIC_READ,
                user.sid_bytes.as_ptr() as PSID,
            )
        };
        assert_ne!(add_user_ok, 0, "AddAccessAllowedAce for user failed");

        let add_world_ok = unsafe {
            AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_WRITE_DATA,
                world_sid.as_ptr() as PSID,
            )
        };
        assert_ne!(add_world_ok, 0, "AddAccessAllowedAce for World failed");

        set_protected_dacl(path, acl);
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_untrusted_write_ace() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("untrusted_write_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        set_untrusted_world_write_dacl(&file_path, &user);

        let res = read_authorized_keys_strict(&user, Some(&file_path));
        assert!(res.is_err(), "untrusted write ACE must be rejected");
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("grants write access to untrusted principal"),
            "expected untrusted principal write error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_directory_mode_roundtrip() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let dir_path = tmp.path().join("keys_dir");
        std::fs::create_dir(&dir_path).unwrap();
        let user_file = dir_path.join(&user.username);
        std::fs::write(&user_file, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA dirtest\n").unwrap();

        let content = read_authorized_keys_strict(&user, Some(&dir_path))
            .expect("reading valid directory-mode authorized_keys must succeed")
            .expect("directory-mode authorized_keys content must be Some");
        assert!(content.contains("dirtest"));
    }

    #[test]
    fn test_strict_custom_authorized_keys_directory_mode_rejects_untrusted_write_ace_on_file() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let dir_path = tmp.path().join("keys_dir_untrusted_file");
        std::fs::create_dir(&dir_path).unwrap();
        let user_file = dir_path.join(&user.username);
        std::fs::write(&user_file, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA dirtest\n").unwrap();

        set_untrusted_world_write_dacl(&user_file, &user);

        let res = read_authorized_keys_strict(&user, Some(&dir_path));
        assert!(
            res.is_err(),
            "directory-resolved file with untrusted write ACE must be rejected"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("grants write access to untrusted principal"),
            "expected untrusted principal write error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_directory_mode_rejects_untrusted_write_ace_on_dir() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let dir_path = tmp.path().join("keys_dir_untrusted_dir");
        std::fs::create_dir(&dir_path).unwrap();
        let user_file = dir_path.join(&user.username);
        std::fs::write(&user_file, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA dirtest\n").unwrap();

        set_untrusted_world_write_dacl(&dir_path, &user);

        let res = read_authorized_keys_strict(&user, Some(&dir_path));
        assert!(
            res.is_err(),
            "directory with untrusted write ACE must be rejected"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("grants write access to untrusted principal"),
            "expected untrusted principal write error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_callback_ace() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("callback_ace_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);

        // Ensure the trusted user can open the file so DACL inspection runs
        let add_user_ok = unsafe {
            AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                GENERIC_READ,
                user.sid_bytes.as_ptr() as PSID,
            )
        };
        assert_ne!(add_user_ok, 0, "AddAccessAllowedAce for user failed");

        // Append a callback ACE (ACCESS_ALLOWED_CALLBACK_ACE_TYPE = 9)
        const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
        let sid_len = user.sid_bytes.len();
        let ace_bytes =
            (std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>() + sid_len + 3) & !3;
        let mut ace_words = vec![0u32; ace_bytes / 4];
        let header = ace_words.as_mut_ptr().cast::<ACE_HEADER>();
        unsafe {
            (*header).AceType = ACCESS_ALLOWED_CALLBACK_ACE_TYPE;
            (*header).AceFlags = 0;
            (*header).AceSize = ace_bytes as u16;
            ace_words[1] = FILE_WRITE_DATA;
            std::ptr::copy_nonoverlapping(
                user.sid_bytes.as_ptr(),
                ace_words.as_mut_ptr().add(2).cast::<u8>(),
                sid_len,
            );
        }

        let add_cb_ok = unsafe {
            AddAce(
                acl,
                ACL_REVISION,
                u32::MAX,
                ace_words.as_ptr().cast(),
                ace_bytes as u32,
            )
        };
        assert_ne!(add_cb_ok, 0, "AddAce failed");

        set_protected_dacl(&file_path, acl);

        let res = read_authorized_keys_strict(&user, Some(&file_path));
        assert!(res.is_err(), "callback ACE must be rejected fail-closed");
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("contains non-standard ACE type 9"),
            "expected non-standard ACE type error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_untrusted_parent_dir_dacl() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let sub_dir = tmp.path().join("untrusted_parent");
        std::fs::create_dir(&sub_dir).unwrap();
        let file_path = sub_dir.join("custom_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        set_untrusted_world_write_dacl(&sub_dir, &user);

        let res = read_authorized_keys_strict(&user, Some(&file_path));
        assert!(
            res.is_err(),
            "file under parent dir with untrusted write ACE must be rejected"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("grants write access to untrusted principal"),
            "expected untrusted principal write error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_intermediate_reparse_point() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let real_dir = tmp.path().join("real_root");
        let sub_dir = real_dir.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();

        let user_file = sub_dir.join(&user.username);
        let custom_file = sub_dir.join("custom_keys");
        std::fs::write(&user_file, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA junc\n").unwrap();
        std::fs::write(&custom_file, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA junc\n").unwrap();

        let junction_dir = tmp.path().join("junction_root");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction_dir)
            .arg(&real_dir)
            .status()
            .expect("invoke cmd mklink /J");
        assert!(status.success(), "mklink /J failed");

        let direct_res = read_authorized_keys_strict(&user, Some(&junction_dir));
        let dir_mode_res = read_authorized_keys_strict(&user, Some(&junction_dir.join("sub")));
        let file_mode_res =
            read_authorized_keys_strict(&user, Some(&junction_dir.join("sub").join("custom_keys")));

        let _ = std::fs::remove_dir(&junction_dir);

        assert!(direct_res.is_err(), "direct junction must be rejected");
        assert!(
            dir_mode_res.is_err(),
            "directory mode via intermediate junction must be rejected"
        );
        assert!(
            file_mode_res.is_err(),
            "file mode via intermediate junction must be rejected"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_parent_dir_traversal() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let sub_dir = tmp.path().join("sub");
        std::fs::create_dir(&sub_dir).unwrap();
        let file_path = tmp.path().join("custom_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test\n").unwrap();

        let traversal_path = sub_dir.join("..").join("custom_keys");
        let res = read_authorized_keys_strict(&user, Some(&traversal_path));
        assert!(res.is_err(), "'..' traversal must be rejected");
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("parent directory traversal"),
            "expected traversal error, got: {err_msg}"
        );
    }

    #[test]
    fn test_strict_custom_authorized_keys_traverses_without_list_directory_right() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let ancestor = tmp.path().join("no_list_ancestor");
        let sub_dir = ancestor.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let file_path = sub_dir.join("custom_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA trav\n").unwrap();
        // Protect `sub_dir` before updating `ancestor` so Win32 ACL inheritance propagation does
        // not strip trusted ACEs from `sub_dir` and `file_path`.
        apply_trusted_inheritable_dacl(&sub_dir, &user);

        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);
        let add_ok = unsafe {
            AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                user.sid_bytes.as_ptr() as PSID,
            )
        };
        assert_ne!(add_ok, 0, "AddAccessAllowedAce failed");
        set_protected_dacl(&ancestor, acl);

        assert!(
            std::fs::read_dir(&ancestor).is_err(),
            "ancestor directory must not grant list directory rights"
        );

        let res = read_authorized_keys_strict(&user, Some(&file_path));

        // Restore full access before asserting so TempDir cleanup always succeeds.
        let mut restore_buf = vec![0u32; 256];
        let restore_acl = init_acl(&mut restore_buf);
        let restore_ok = unsafe {
            AddAccessAllowedAce(
                restore_acl,
                ACL_REVISION,
                GENERIC_ALL,
                user.sid_bytes.as_ptr() as PSID,
            )
        };
        assert_ne!(restore_ok, 0);
        set_protected_dacl(&ancestor, restore_acl);

        let content = res
            .expect("traversal through non-listable ancestor must succeed")
            .expect("content must be Some");
        assert!(content.contains("trav"));
    }

    #[test]
    fn test_strict_custom_authorized_keys_rejects_concurrent_writer() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let file_path = tmp.path().join("concurrent_writer_keys");
        std::fs::write(&file_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA orig\n").unwrap();

        let _writer = OpenOptions::new()
            .write(true)
            .open(&file_path)
            .expect("open concurrent write handle");

        let res = read_authorized_keys_strict(&user, Some(&file_path));
        assert!(
            res.is_err(),
            "reading authorized_keys while an active writer handle exists must fail closed"
        );
    }

    #[test]
    fn test_directory_mode_candidates_and_qualified_account_isolation() {
        let user = get_test_user();
        let contoso_alice = OsUser {
            username: r"CONTOSO\alice".into(),
            domain: "CONTOSO".into(),
            sid_bytes: user.sid_bytes.clone(),
            sid_string: format!("{}-1001", user.sid_string),
            home: user.home.clone(),
            is_admin: user.is_admin,
        };
        let fabrikam_alice = OsUser {
            username: r"FABRIKAM\alice".into(),
            domain: "FABRIKAM".into(),
            sid_bytes: user.sid_bytes.clone(),
            sid_string: format!("{}-2002", user.sid_string),
            home: user.home.clone(),
            is_admin: user.is_admin,
        };
        assert_eq!(
            directory_mode_candidates(&contoso_alice),
            vec![OsString::from(&contoso_alice.sid_string)]
        );
        assert_eq!(
            directory_mode_candidates(&fabrikam_alice),
            vec![OsString::from(&fabrikam_alice.sid_string)]
        );
        assert_ne!(
            directory_mode_candidates(&contoso_alice),
            directory_mode_candidates(&fabrikam_alice)
        );
        assert_eq!(
            directory_mode_candidates(&user),
            vec![
                OsString::from(&user.sid_string),
                OsString::from(&user.username)
            ]
        );

        let tmp = create_trusted_tempdir(&user);
        let dir_path = tmp.path().join("qualified_dir");
        std::fs::create_dir(&dir_path).unwrap();

        std::fs::write(
            dir_path.join("alice"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA short_alice\n",
        )
        .unwrap();
        std::fs::write(
            dir_path.join(&contoso_alice.sid_string),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA contoso_key\n",
        )
        .unwrap();

        let contoso_content = read_authorized_keys_strict(&contoso_alice, Some(&dir_path))
            .expect("CONTOSO\\alice SID lookup must succeed")
            .expect("CONTOSO\\alice key must be Some");
        assert!(contoso_content.contains("contoso_key"));

        assert_eq!(
            read_authorized_keys_strict(&fabrikam_alice, Some(&dir_path)).unwrap(),
            None
        );

        std::fs::write(
            dir_path.join(&user.username),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA legacy_short\n",
        )
        .unwrap();
        let short_fallback = read_authorized_keys_strict(&user, Some(&dir_path))
            .unwrap()
            .unwrap();
        assert!(short_fallback.contains("legacy_short"));

        let sid_file = dir_path.join(&user.sid_string);
        std::fs::write(
            &sid_file,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA sid_preferred\n",
        )
        .unwrap();
        let sid_preferred = read_authorized_keys_strict(&user, Some(&dir_path))
            .unwrap()
            .unwrap();
        assert!(sid_preferred.contains("sid_preferred"));

        set_untrusted_world_write_dacl(&sid_file, &user);
        assert!(
            read_authorized_keys_strict(&user, Some(&dir_path)).is_err(),
            "unsafe SID key file must fail closed rather than falling back to short name"
        );
    }

    fn assert_protected_host_key_dacl(path: &Path, is_dir: bool, allow_users_read_expected: bool) {
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        let handle = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(flags)
            .open(path)
            .unwrap();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: *mut c_void = null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "GetSecurityInfo failed: {rc}");
        assert!(!sd.is_null());

        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        let ctrl_ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) };
        assert_ne!(ctrl_ok, 0, "GetSecurityDescriptorControl failed");
        assert_ne!(
            control & SE_DACL_PROTECTED,
            0,
            "SE_DACL_PROTECTED must be set on {}",
            path.display()
        );

        let users_sid = well_known_sid(WinBuiltinUsersSid);
        let acl = unsafe { &*dacl };
        let mut found_users = false;
        for i in 0..acl.AceCount {
            let mut ace_ptr: *mut c_void = null_mut();
            assert_ne!(unsafe { GetAce(dacl, i as u32, &mut ace_ptr) }, 0);
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if header.AceType == 0 {
                let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                let sid = std::ptr::addr_of!(ace.SidStart) as PSID;
                if unsafe { EqualSid(sid, users_sid.as_ptr() as PSID) } != FALSE {
                    found_users = true;
                }
            }
        }
        unsafe { LocalFree(sd) };
        assert_eq!(
            found_users,
            allow_users_read_expected,
            "unexpected BUILTIN\\Users ACE presence on {}",
            path.display()
        );
    }

    #[test]
    fn test_write_host_key_strict_protected_acl_and_parent_preservation() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let existing_parent = tmp.path().join("etc_like");
        std::fs::create_dir(&existing_parent).unwrap();

        // Give existing_parent a protected DACL that includes inheritable BUILTIN\Users read,
        // mirroring a shared config folder where child host keys must block inheritance.
        let system_sid = well_known_sid(WinLocalSystemSid);
        let admins_sid = well_known_sid(WinBuiltinAdministratorsSid);
        let users_sid = well_known_sid(WinBuiltinUsersSid);
        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);
        let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        for sid in [
            system_sid.as_ptr() as PSID,
            admins_sid.as_ptr() as PSID,
            user.sid_bytes.as_ptr() as PSID,
        ] {
            assert_ne!(
                unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, inherit, GENERIC_ALL, sid) },
                0
            );
        }
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    inherit,
                    GENERIC_READ,
                    users_sid.as_ptr() as PSID,
                )
            },
            0
        );
        set_protected_dacl(&existing_parent, acl);

        let direct_key = existing_parent.join("ssh_host_direct_key");
        write_host_key_strict(&direct_key, b"direct-key").unwrap();
        assert_eq!(std::fs::read(&direct_key).unwrap(), b"direct-key");
        assert_protected_host_key_dacl(&existing_parent, true, true);
        assert_protected_host_key_dacl(&direct_key, false, false);

        let nested_key = existing_parent
            .join("vsock-sshd")
            .join("ssh_host_nested_key");
        write_host_key_strict(&nested_key, b"nested-key").unwrap();
        assert_eq!(std::fs::read(&nested_key).unwrap(), b"nested-key");
        assert_protected_host_key_dacl(&existing_parent, true, true);
        assert_protected_host_key_dacl(nested_key.parent().unwrap(), true, false);
        assert_protected_host_key_dacl(&nested_key, false, false);

        // Existing host key must fail with AlreadyExists without overwriting contents.
        let err = write_host_key_strict(&direct_key, b"overwrite").unwrap_err();
        let is_already_exists = err.chain().any(|c| {
            c.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
        });
        assert!(is_already_exists, "expected AlreadyExists, got: {err}");
        assert_eq!(std::fs::read(&direct_key).unwrap(), b"direct-key");
    }

    #[test]
    fn test_write_host_key_strict_rejects_untrusted_parent_and_reparse_point() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);

        // Parent dir with untrusted World write ACE must be rejected (both direct and missing child).
        let writable_parent = tmp.path().join("writable_parent");
        std::fs::create_dir(&writable_parent).unwrap();
        set_untrusted_world_write_dacl(&writable_parent, &user);
        assert!(write_host_key_strict(&writable_parent.join("host_key"), b"k").is_err());
        let writable_missing_sub = writable_parent.join("missing_sub");
        assert!(write_host_key_strict(&writable_missing_sub.join("host_key"), b"k").is_err());
        assert!(!writable_missing_sub.exists());

        // Containing directory granting an untrusted principal FILE_DELETE_CHILD must be
        // rejected BEFORE creating a missing host-key subdirectory under it.
        const FILE_DELETE_CHILD: u32 = 0x0040;
        let delete_child_parent = tmp.path().join("delete_child_parent");
        std::fs::create_dir(&delete_child_parent).unwrap();
        let system_sid = well_known_sid(WinLocalSystemSid);
        let admins_sid = well_known_sid(WinBuiltinAdministratorsSid);
        let users_sid = well_known_sid(WinBuiltinUsersSid);
        let mut dc_acl_buf = vec![0u32; 256];
        let dc_acl = init_acl(&mut dc_acl_buf);
        for sid in [
            system_sid.as_ptr() as PSID,
            admins_sid.as_ptr() as PSID,
            user.sid_bytes.as_ptr() as PSID,
        ] {
            assert_ne!(
                unsafe { AddAccessAllowedAce(dc_acl, ACL_REVISION, GENERIC_ALL, sid) },
                0
            );
        }
        assert_ne!(
            unsafe {
                AddAccessAllowedAce(
                    dc_acl,
                    ACL_REVISION,
                    FILE_DELETE_CHILD,
                    users_sid.as_ptr() as PSID,
                )
            },
            0
        );
        set_protected_dacl(&delete_child_parent, dc_acl);
        let missing_sub = delete_child_parent.join("missing_hostkeys");
        assert!(write_host_key_strict(&missing_sub.join("host_key"), b"k").is_err());
        assert!(
            !missing_sub.exists(),
            "missing subdirectory must not be created inside unsafe containing directory"
        );

        // Intermediate junction/reparse point and '..' traversal must be rejected.
        let real_dir = tmp.path().join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let junction_dir = tmp.path().join("junction_dir");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction_dir)
            .arg(&real_dir)
            .status()
            .expect("invoke cmd mklink /J");
        assert!(status.success(), "mklink /J failed");

        let reparse_res = write_host_key_strict(&junction_dir.join("host_key"), b"k");
        let _ = std::fs::remove_dir(&junction_dir);
        assert!(
            reparse_res.is_err(),
            "reparse point ancestor must be rejected"
        );
        assert!(write_host_key_strict(&real_dir.join("..").join("host_key"), b"k").is_err());
    }

    #[test]
    fn test_temp_host_key_creation_retries_collisions_and_never_returns_already_exists() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let dir = tmp.path().join("keys");
        std::fs::create_dir(&dir).unwrap();

        let key_path = dir.join("ssh_host_ed25519_key");
        let stale_name = ".vsock-sshd-hostkey.tmp.stale";
        std::fs::write(dir.join(stale_name), "leftover").unwrap();

        let proc_user_sid = current_process_non_privileged_sid().unwrap();
        let parent_dir = ensure_host_key_dir_no_reparse(&dir, proc_user_sid.as_deref()).unwrap();
        let file_sec = build_host_key_security(false).unwrap();

        let (retried_name, retry_file) =
            create_exclusive_temp_host_key(&parent_dir, &key_path, &file_sec, |attempt| {
                if attempt == 0 {
                    stale_name.to_string()
                } else {
                    format!("{stale_name}.retry.{attempt}")
                }
            })
            .expect("collision on attempt 0 must retry and succeed");
        drop(retry_file);
        assert_eq!(
            retried_name,
            OsStr::new(".vsock-sshd-hostkey.tmp.stale.retry.1")
        );
        let retried_path = dir.join(&retried_name);
        assert!(retried_path.exists());
        let _ = std::fs::remove_file(retried_path);

        let exhausted_err =
            create_exclusive_temp_host_key(&parent_dir, &key_path, &file_sec, |_| {
                stale_name.to_string()
            })
            .unwrap_err();
        assert!(
            !exhausted_err.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
            }),
            "temp filename exhaustion must not return AlreadyExists: {exhausted_err}"
        );
    }

    #[test]
    fn test_authorized_keys_owner_policy_matrix() {
        // Admin default file: SYSTEM/Admins allowed, personal SID alone rejected.
        let admin_default = authorized_keys_owner_policy(true, false);
        assert!(owner_policy_allows(true, false, false, admin_default));
        assert!(owner_policy_allows(false, true, false, admin_default));
        assert!(!owner_policy_allows(false, false, true, admin_default));

        // Admin custom file: SYSTEM/Admins allowed, personal SID alone rejected.
        let admin_custom = authorized_keys_owner_policy(true, true);
        assert!(owner_policy_allows(true, false, false, admin_custom));
        assert!(owner_policy_allows(false, true, false, admin_custom));
        assert!(!owner_policy_allows(false, false, true, admin_custom));

        // Non-admin default file: SYSTEM/Admins or the target user allowed.
        let user_default = authorized_keys_owner_policy(false, false);
        assert!(owner_policy_allows(true, false, false, user_default));
        assert!(owner_policy_allows(false, true, false, user_default));
        assert!(owner_policy_allows(false, false, true, user_default));
        assert!(!owner_policy_allows(false, false, false, user_default));

        // Non-admin custom file: strictly only the target user's SID allowed.
        let user_custom = authorized_keys_owner_policy(false, true);
        assert!(!owner_policy_allows(true, false, false, user_custom));
        assert!(!owner_policy_allows(false, true, false, user_custom));
        assert!(owner_policy_allows(false, false, true, user_custom));
    }

    #[test]
    fn test_read_host_key_strict_validates_dacl_reparse_and_limits() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let dir = tmp.path().join("keys");
        std::fs::create_dir(&dir).unwrap();

        let missing = dir.join("missing_key");
        assert_eq!(read_host_key_strict(&missing).unwrap(), None);
        assert_eq!(
            read_host_key_strict(&dir.join("missing_sub").join("k")).unwrap(),
            None
        );

        let protected_key = dir.join("ssh_host_ed25519_key");
        write_host_key_strict(&protected_key, b"valid-host-key").unwrap();
        assert_eq!(
            read_host_key_strict(&protected_key).unwrap().as_deref(),
            Some("valid-host-key")
        );

        // Inherited BUILTIN\Users read access (e.g. ambient %ProgramData%) must fail closed.
        let program_data_like = tmp.path().join("program_data_like");
        std::fs::create_dir(&program_data_like).unwrap();
        let system_sid = well_known_sid(WinLocalSystemSid);
        let admins_sid = well_known_sid(WinBuiltinAdministratorsSid);
        let users_sid = well_known_sid(WinBuiltinUsersSid);
        let mut acl_buf = vec![0u32; 256];
        let acl = init_acl(&mut acl_buf);
        let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        for sid in [
            system_sid.as_ptr() as PSID,
            admins_sid.as_ptr() as PSID,
            user.sid_bytes.as_ptr() as PSID,
        ] {
            assert_ne!(
                unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, inherit, GENERIC_ALL, sid) },
                0
            );
        }
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    inherit,
                    GENERIC_READ,
                    users_sid.as_ptr() as PSID,
                )
            },
            0
        );
        set_protected_dacl(&program_data_like, acl);

        let inherited_key = program_data_like.join("inherited_permissive_key");
        std::fs::write(&inherited_key, "should-reject").unwrap();
        let legacy_err = read_host_key_strict(&inherited_key)
            .expect_err("host key with inherited BUILTIN\\Users read ACE must be rejected");
        let legacy_msg = format!("{legacy_err:#}");
        assert!(
            legacy_msg.contains("S-1-5-32-545")
                && legacy_msg.contains("icacls")
                && legacy_msg.contains(&inherited_key.display().to_string()),
            "expected offending SID and icacls remediation hint for dir and key file, got: {legacy_msg}"
        );
        assert_eq!(std::fs::read(&inherited_key).unwrap(), b"should-reject");

        // Null DACL and untrusted World write ACE must be rejected.
        let null_dacl_key = dir.join("null_dacl_key");
        std::fs::write(&null_dacl_key, "k").unwrap();
        set_protected_dacl(&null_dacl_key, null());
        assert!(read_host_key_strict(&null_dacl_key).is_err());

        let world_key = dir.join("world_key");
        std::fs::write(&world_key, "k").unwrap();
        set_untrusted_world_write_dacl(&world_key, &user);
        assert!(read_host_key_strict(&world_key).is_err());

        // Reparse point ancestor and oversized key (> 64 KiB) must be rejected.
        let junction_dir = tmp.path().join("junction_keys");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction_dir)
            .arg(&dir)
            .status()
            .expect("invoke cmd mklink /J");
        assert!(status.success(), "mklink /J failed");
        let junction_res = read_host_key_strict(&junction_dir.join("ssh_host_ed25519_key"));
        let _ = std::fs::remove_dir(&junction_dir);
        assert!(junction_res.is_err());

        let big_key = dir.join("oversized_key");
        let big_pem = vec![b'A'; (MAX_HOST_KEY_BYTES + 1) as usize];
        write_host_key_strict(&big_key, &big_pem).unwrap();
        assert!(read_host_key_strict(&big_key).is_err());
    }

    #[test]
    fn test_host_key_paths_reject_trailing_separators_and_dot_dir() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);

        for raw_suffix in [r"host\", "host/", r"host\.", "host/.", ".", "..", ""] {
            let invalid = if raw_suffix.is_empty() {
                PathBuf::from("")
            } else {
                PathBuf::from(format!(r"{}\{}", tmp.path().display(), raw_suffix))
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

        let valid = tmp.path().join("host");
        write_host_key_strict(&valid, b"valid-host").unwrap();
        assert_eq!(
            read_host_key_strict(&valid).unwrap().as_deref(),
            Some("valid-host")
        );
    }

    #[test]
    fn test_legacy_host_key_acl_context_distinguishes_parent_and_key() {
        let parent_msg = legacy_host_key_acl_context(Path::new(r"C:\ProgramData\vsock-sshd"), true);
        assert!(parent_msg.contains("parent directory"));
        assert!(parent_msg.contains(r"C:\ProgramData\vsock-sshd"));
        assert!(parent_msg.contains("do not delete only the key file"));
        assert!(parent_msg.contains("dedicated to vsock-sshd"));

        let key_msg = legacy_host_key_acl_context(
            Path::new(r"C:\ProgramData\vsock-sshd\ssh_host_ed25519_key"),
            false,
        );
        assert!(key_msg.contains("host key file"));
        assert!(key_msg.contains("delete and rotate it on restart"));
        assert!(key_msg.contains("changes the server host identity"));
    }

    #[test]
    fn test_read_host_key_strict_retries_sharing_violation_across_publish_window() {
        let user = get_test_user();
        let tmp = create_trusted_tempdir(&user);
        let dir = tmp.path().join("keys");
        let key_path = dir.join("shared_host_key");
        write_host_key_strict(&key_path, b"concurrent-win-key").unwrap();

        // Hold an exclusive share_mode(0) write handle beyond 25ms (60ms) to verify
        // read_host_key_strict covers scheduler delays during publication.
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&key_path)
            .unwrap();
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(60));
                drop(lock_file);
            });
            assert_eq!(
                read_host_key_strict(&key_path).unwrap().as_deref(),
                Some("concurrent-win-key")
            );
        });

        // A sharing violation outliving the bounded retry must fail closed, never return Ok(None).
        let persistent_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&key_path)
            .unwrap();
        let proc_user_sid = current_process_non_privileged_sid().unwrap();
        let parent_dir = ensure_host_key_dir_no_reparse(&dir, proc_user_sid.as_deref()).unwrap();
        let exhausted = open_child_no_reparse_retry_sharing_with_budget(
            &parent_dir,
            OsStr::new("shared_host_key"),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            4,
            std::time::Duration::from_millis(5),
        );
        drop(persistent_lock);
        assert!(
            exhausted.is_err(),
            "sharing violation past retry budget must fail closed"
        );
    }
}
