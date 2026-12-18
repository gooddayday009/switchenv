use crate::i18n::{is_en, tr};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::ptr;
use uuid::Uuid;
use zeroize::Zeroizing;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenLinkedToken, TokenStatistics, TOKEN_LINKED_TOKEN, TOKEN_QUERY,
    TOKEN_STATISTICS,
};
use windows::Win32::Storage::FileSystem::{
    BusTypeUsb, CreateFileW, DeleteVolumeMountPointW, FindFirstVolumeW, FindNextVolumeW,
    FindVolumeClose, GetDriveTypeW, GetFileAttributesW, GetVolumeInformationW,
    GetVolumePathNamesForVolumeNameW, SetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_BINARY,
    REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_VALUE_TYPE,
};
use windows::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW,
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[link(name = "kernel32")]
extern "system" {
    fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: u32,
        lpInBuffer: *const std::ffi::c_void,
        nInBufferSize: u32,
        lpOutBuffer: *mut std::ffi::c_void,
        nOutBufferSize: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut std::ffi::c_void,
    ) -> i32;
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DRIVE_REMOVABLE_CONST: u32 = 2;

const SWITCHENV_PARENT_REG_KEY: &str = r"Software\SwitchEnv";
const VOLATILE_SESSION_SUBKEY: &str = r"Software\SwitchEnv\VolatileSession";

/// Default registry value slot name used for caching the derived master-password session key.
pub const DEFAULT_VOLATILE_SESSION_SLOT: &str = "MasterPasswordSession";

/// Hidden directory created inside the USB hidden volume (`\\?\Volume{GUID}\.switchenv\`).
pub const USB_HIDDEN_DIR_NAME: &str = ".switchenv";
/// Metadata marker file inside `.switchenv\`.
pub const USB_META_FILE_NAME: &str = "SWENVKEY.meta";
/// Filesystem label assigned to the 16 MB hidden FAT partition.
pub const USB_VOLUME_LABEL: &str = "SWENVKEY";
/// Magic header for `.switchenv\<KEY_ID>.key` (8 bytes) followed by 32-byte `s_usb`.
pub const USB_KEY_SLOT_MAGIC: &[u8; 8] = b"SWUSBK01";

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

// ============================================================================
// 1. Master Password Mode: Windows Logon-Session Volatile In-Memory Cache
// ============================================================================

unsafe fn query_token_auth_luid(token: HANDLE) -> Result<[u8; 8], String> {
    let mut stats = TOKEN_STATISTICS::default();
    let mut ret_len = 0u32;
    GetTokenInformation(
        token,
        TokenStatistics,
        Some(&mut stats as *mut _ as *mut _),
        std::mem::size_of::<TOKEN_STATISTICS>() as u32,
        &mut ret_len,
    )
    .map_err(|e| {
        if is_en() {
            format!("GetTokenInformation(TokenStatistics) failed: {}", e)
        } else {
            format!("读取登录会话 TokenStatistics 失败：{}", e)
        }
    })?;

    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&stats.AuthenticationId.LowPart.to_le_bytes());
    out[4..].copy_from_slice(&stats.AuthenticationId.HighPart.to_le_bytes());
    Ok(out)
}

/// Query the current Windows logon session's 64-bit `AuthenticationId` (`LUID`)
/// via `OpenProcessToken` + `GetTokenInformation(TokenStatistics)`.
///
/// This LUID uniquely identifies the interactive logon session and is guaranteed
/// by the Windows kernel to change across user sign-out / sign-in or reboot.
pub fn current_logon_luid() -> Result<[u8; 8], String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| {
            if is_en() {
                format!("OpenProcessToken failed: {}", e)
            } else {
                format!("OpenProcessToken 失败：{}", e)
            }
        })?;

        let res = query_token_auth_luid(token);
        let _ = CloseHandle(token);
        res
    }
}

/// When UAC split-token is active, an elevated desktop GUI (`run_as_admin = true`) and a
/// non-elevated terminal (`switchenv-cli`) within the same interactive user sign-in hold
/// paired tokens linked via `TokenLinkedToken`. Both tokens are destroyed by the kernel on
/// user sign-out or reboot.
fn linked_logon_luid() -> Option<Zeroizing<[u8; 8]>> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;

        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenLinkedToken,
            Some(&mut linked as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);

        if !ok || linked.LinkedToken.is_invalid() || linked.LinkedToken.0.is_null() {
            return None;
        }

        let luid_res = query_token_auth_luid(linked.LinkedToken).ok();
        let _ = CloseHandle(linked.LinkedToken);
        luid_res.map(Zeroizing::new)
    }
}

/// Query `(LogonTime, ConnectTime, DisconnectTime)` (24 bytes LE) for the current WTS session via
/// `WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, ...)`.
///
/// Whenever the user switches Windows users (`WTS_CONSOLE_DISCONNECT` -> `WTS_CONSOLE_CONNECT`) or
/// disconnects and reconnects Remote Desktop (`WTS_REMOTE_DISCONNECT` -> `WTS_REMOTE_CONNECT`),
/// `ConnectTime` and `DisconnectTime` change even if `SwitchEnv` was not running in the background,
/// cryptographically invalidating any stale `VolatileSession` DPAPI blob.
/// Gracefully degrades to `[0u8; 24]` if WTS session info is unavailable in minimal environments.
pub fn current_wts_session_timestamps() -> [u8; 24] {
    unsafe {
        let mut buf = PWSTR::null();
        let mut bytes_returned = 0u32;
        let ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes_returned,
        )
        .is_ok();

        let mut out = [0u8; 24];
        if ok && !buf.0.is_null() {
            if (bytes_returned as usize) >= std::mem::size_of::<WTSINFOEXW>() {
                let info = ptr::read_unaligned(buf.0 as *const WTSINFOEXW);
                if info.Level == 1 {
                    let lvl1 = info.Data.WTSInfoExLevel1;
                    out[0..8].copy_from_slice(&lvl1.LogonTime.to_le_bytes());
                    out[8..16].copy_from_slice(&lvl1.ConnectTime.to_le_bytes());
                    out[16..24].copy_from_slice(&lvl1.DisconnectTime.to_le_bytes());
                }
            }
            WTSFreeMemory(buf.0 as *mut std::ffi::c_void);
        }
        out
    }
}

/// Concatenate 8-byte `Logon LUID` with 24-byte `WTSSessionInfoEx` `(LogonTime, ConnectTime, DisconnectTime)`
/// into a 32-byte DPAPI `pOptionalEntropy` buffer.
fn build_session_entropy(luid: &[u8; 8], wts_times: &[u8; 24]) -> Zeroizing<[u8; 32]> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    entropy[0..8].copy_from_slice(luid);
    entropy[8..32].copy_from_slice(wts_times);
    entropy
}

fn dpapi_protect_with_entropy(plaintext: &[u8], entropy_bytes: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        let desc = to_wide_nul("SwitchEnvVolatileSession");

        CryptProtectData(
            &input,
            PCWSTR(desc.as_ptr()),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| {
            if is_en() {
                format!("CryptProtectData failed: {}", e)
            } else {
                format!("会话密钥 DPAPI 保护失败：{}", e)
            }
        })?;

        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let ciphertext = slice.to_vec();
        let _ = LocalFree(HLOCAL(output.pbData as *mut _));
        Ok(ciphertext)
    }
}

fn dpapi_unprotect_with_entropy(
    ciphertext: &[u8],
    entropy_bytes: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    if ciphertext.is_empty() {
        return None;
    }
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();

        if CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .is_err()
        {
            return None;
        }

        let len = output.cbData as usize;
        let result = if len == 32 && !output.pbData.is_null() {
            let mut key = Zeroizing::new([0u8; 32]);
            let slice = std::slice::from_raw_parts(output.pbData, 32);
            key.copy_from_slice(slice);
            Some(key)
        } else {
            None
        };

        if !output.pbData.is_null() {
            ptr::write_bytes(output.pbData, 0, len);
            let _ = LocalFree(HLOCAL(output.pbData as *mut _));
        }
        result
    }
}

fn ensure_parent_reg_key() -> Result<(), String> {
    unsafe {
        let parent_w = to_wide_nul(SWITCHENV_PARENT_REG_KEY);
        let mut hparent = HKEY::default();
        let st = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(parent_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_SET_VALUE,
            None,
            &mut hparent,
            None,
        );
        if st != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW(parent) failed: {:?}", st));
        }
        let _ = RegCloseKey(hparent);
        Ok(())
    }
}

fn save_volatile_session_key_with_entropy(
    subkey: &str,
    slot_name: &str,
    session_key: &[u8; 32],
    entropy: &[u8],
) -> Result<(), String> {
    if slot_name.trim().is_empty() {
        return Err("slot_name cannot be empty".to_string());
    }
    ensure_parent_reg_key()?;
    let ciphertext = dpapi_protect_with_entropy(session_key, entropy)?;

    unsafe {
        let subkey_w = to_wide_nul(subkey);
        let mut hkey = HKEY::default();
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE | KEY_READ,
            None,
            &mut hkey,
            None,
        );
        if status != ERROR_SUCCESS {
            return Err(if is_en() {
                format!("Failed to create volatile registry key: {:?}", status)
            } else {
                format!("创建纯内存易失注册表键失败：{:?}", status)
            });
        }

        let slot_w = to_wide_nul(slot_name);
        let set_st = RegSetValueExW(
            hkey,
            PCWSTR(slot_w.as_ptr()),
            0,
            REG_BINARY,
            Some(&ciphertext),
        );
        let _ = RegCloseKey(hkey);

        if set_st != ERROR_SUCCESS {
            return Err(if is_en() {
                format!("Failed to store volatile session key: {:?}", set_st)
            } else {
                format!("写入易失会话密钥失败：{:?}", set_st)
            });
        }
        Ok(())
    }
}

fn load_volatile_session_key_with_entropy(
    subkey: &str,
    slot_name: &str,
    entropy: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    if slot_name.trim().is_empty() {
        return None;
    }
    unsafe {
        let subkey_w = to_wide_nul(subkey);
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }

        let slot_w = to_wide_nul(slot_name);
        let mut val_type = REG_VALUE_TYPE::default();
        let mut data_len = 0u32;
        let query_st = RegQueryValueExW(
            hkey,
            PCWSTR(slot_w.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut data_len),
        );
        if query_st != ERROR_SUCCESS || val_type != REG_BINARY || data_len == 0 || data_len > 65536
        {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u8; data_len as usize];
        let read_st = RegQueryValueExW(
            hkey,
            PCWSTR(slot_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut data_len),
        );
        let _ = RegCloseKey(hkey);

        if read_st != ERROR_SUCCESS || val_type != REG_BINARY {
            return None;
        }
        buf.truncate(data_len as usize);
        dpapi_unprotect_with_entropy(&buf, entropy)
    }
}

fn clear_volatile_subkey(parent_key: &str, leaf_name: &str, full_subkey: &str) {
    unsafe {
        let subkey_w = to_wide_nul(full_subkey);
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        ) == ERROR_SUCCESS
        {
            let mut names = Vec::new();
            let mut idx = 0u32;
            let mut name_buf = vec![0u16; 512];
            loop {
                let mut name_len = name_buf.len() as u32;
                let st = RegEnumValueW(
                    hkey,
                    idx,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    None,
                    None,
                    None,
                );
                if st == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if st != ERROR_SUCCESS {
                    break;
                }
                names.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
                idx += 1;
            }
            for name in names {
                let name_w = to_wide_nul(&name);
                let _ = RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr()));
            }
            let _ = RegCloseKey(hkey);
        }

        let parent_w = to_wide_nul(parent_key);
        let mut hparent = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(parent_w.as_ptr()),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hparent,
        ) == ERROR_SUCCESS
        {
            let leaf_w = to_wide_nul(leaf_name);
            let _ = RegDeleteKeyW(hparent, PCWSTR(leaf_w.as_ptr()));
            let _ = RegCloseKey(hparent);
        }
    }
}

/// Encrypt `session_key` via DPAPI bound to `current_logon_luid() || current_wts_session_timestamps()`
/// (`pOptionalEntropy`) and store it in the kernel in-memory volatile registry key
/// `HKCU\Software\SwitchEnv\VolatileSession` (`REG_OPTION_VOLATILE`).
///
/// Never touches disk; automatically destroyed by the Windows kernel upon sign-out or reboot,
/// and invalidated upon user switch / RDP disconnect-reconnect or explicit session lock.
pub fn save_volatile_session_key(slot_name: &str, session_key: &[u8; 32]) -> Result<(), String> {
    let mut luid = current_logon_luid()?;
    let mut wts_times = current_wts_session_timestamps();
    let entropy = build_session_entropy(&luid, &wts_times);
    let res = save_volatile_session_key_with_entropy(
        VOLATILE_SESSION_SUBKEY,
        slot_name,
        session_key,
        &*entropy,
    );
    zeroize::Zeroize::zeroize(&mut luid);
    zeroize::Zeroize::zeroize(&mut wts_times);
    res
}

fn load_volatile_session_key_with_fallback_entropy(
    subkey: &str,
    slot_name: &str,
    primary_entropy: &[u8],
    linked_entropy: Option<&[u8]>,
) -> Option<Zeroizing<[u8; 32]>> {
    if let Some(found) = load_volatile_session_key_with_entropy(subkey, slot_name, primary_entropy)
    {
        return Some(found);
    }
    if let Some(alt) = linked_entropy {
        if alt != primary_entropy {
            return load_volatile_session_key_with_entropy(subkey, slot_name, alt);
        }
    }
    None
}

/// Load and decrypt a 32-byte session key from `HKCU\Software\SwitchEnv\VolatileSession`
/// bound to the current logon session LUID + WTS session timestamps (falling back to the UAC
/// split-token `TokenLinkedToken` LUID + same WTS session timestamps so elevated desktop GUI
/// and standard CLI terminals share unlock state seamlessly within the same active session).
///
/// Returns `None` if missing, cleared, tampered with, wrong length, after user switch / RDP
/// reconnect, or after sign-out / reboot.
pub fn load_volatile_session_key(slot_name: &str) -> Option<Zeroizing<[u8; 32]>> {
    let mut luid = current_logon_luid().ok()?;
    let mut wts_times = current_wts_session_timestamps();
    let primary_entropy = build_session_entropy(&luid, &wts_times);
    let primary_res = load_volatile_session_key_with_entropy(
        VOLATILE_SESSION_SUBKEY,
        slot_name,
        &*primary_entropy,
    );
    if primary_res.is_some() {
        zeroize::Zeroize::zeroize(&mut luid);
        zeroize::Zeroize::zeroize(&mut wts_times);
        return primary_res;
    }
    let linked_entropy =
        linked_logon_luid().map(|alt_luid| build_session_entropy(&alt_luid, &wts_times));
    let res = load_volatile_session_key_with_fallback_entropy(
        VOLATILE_SESSION_SUBKEY,
        slot_name,
        &*primary_entropy,
        linked_entropy.as_ref().map(|e| &e[..]),
    );
    zeroize::Zeroize::zeroize(&mut luid);
    zeroize::Zeroize::zeroize(&mut wts_times);
    res
}

/// Immediately purge all cached volatile session keys under `HKCU\Software\SwitchEnv\VolatileSession`
/// (used by "Lock Now" and when switching protection modes).
pub fn clear_volatile_session_keys() {
    clear_volatile_subkey(
        SWITCHENV_PARENT_REG_KEY,
        "VolatileSession",
        VOLATILE_SESSION_SUBKEY,
    );
}

// ============================================================================
// 2. Drive-Letterless USB Hidden Volume Scanning & Key Slot / Bundle I/O (0 UAC)
// ============================================================================

/// Normalize a USB key ID by stripping hyphens/spaces/non-alphanumeric characters
/// and converting to uppercase ASCII (e.g. `"8f3a-c91e"` -> `"8F3AC91E"`).
pub fn normalize_key_id(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Format a key ID for human-readable display in 4-character groups separated by `-`
/// (e.g. `"8f3ac91e"` -> `"8F3A-C91E"`).
pub fn format_key_id(id: &str) -> String {
    let norm = normalize_key_id(id);
    if norm.len() <= 4 {
        return norm;
    }
    norm.as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

/// Encode a 32-byte USB secret (`s_usb`) into the 40-byte `.key` slot format (`b"SWUSBK01" || secret`).
pub fn encode_usb_key_slot(secret: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(40));
    buf.extend_from_slice(USB_KEY_SLOT_MAGIC);
    buf.extend_from_slice(secret);
    buf
}

/// Decode and validate a 40-byte `.key` slot file (`b"SWUSBK01" || secret`).
pub fn decode_usb_key_slot(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    if bytes.len() != 40 || &bytes[..8] != USB_KEY_SLOT_MAGIC {
        return Err(tr(
            "U 盘密钥槽文件格式无效或已损坏",
            "Invalid or corrupted USB key slot file",
        )
        .to_string());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes[8..40]);
    Ok(out)
}

/// Normalize a volume GUID path to always end with a trailing backslash
/// (e.g. `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`).
pub fn normalize_volume_guid_path(volume_guid_path: &str) -> String {
    let trimmed = volume_guid_path.trim();
    if trimmed.ends_with('\\') {
        trimmed.to_string()
    } else {
        format!("{}\\", trimmed)
    }
}

/// Located USB key slot secret on a currently attached USB hidden volume.
#[derive(Clone)]
pub struct FoundUsbKeySecret {
    pub volume_guid_path: String,
    pub volume_label: Option<String>,
    pub mount_points: Vec<String>,
    pub secret: Zeroizing<[u8; 32]>,
    pub has_transfer_bundle: bool,
    pub transfer_bundle_path: Option<PathBuf>,
}

impl std::fmt::Debug for FoundUsbKeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoundUsbKeySecret")
            .field("volume_guid_path", &self.volume_guid_path)
            .field("volume_label", &self.volume_label)
            .field("mount_points", &self.mount_points)
            .field("secret", &"[REDACTED]")
            .field("has_transfer_bundle", &self.has_transfer_bundle)
            .field("transfer_bundle_path", &self.transfer_bundle_path)
            .finish()
    }
}

/// Summary of an attached USB volume containing `.switchenv` or labeled `SWENVKEY`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbHiddenVolumeInfo {
    /// Volume GUID path with trailing backslash, e.g. `\\?\Volume{xxxxxxxx-...}\`.
    pub volume_guid_path: String,
    /// Filesystem label if readable (e.g. `Some("SWENVKEY")`).
    pub volume_label: Option<String>,
    /// Mounted DOS paths (empty `[]` for drive-letterless hidden volumes).
    pub mount_points: Vec<String>,
    /// Whether `<volume_guid_path>\.switchenv` currently exists.
    pub has_switchenv_dir: bool,
    /// Normalized key IDs (`<KEY_ID>.key`) present on this volume.
    pub key_ids: Vec<String>,
    /// Full paths to all `transfer_<KEY_ID>.swenvkey` bundles present on this volume.
    pub transfer_bundle_paths: Vec<PathBuf>,
}

fn system_drive_prefix_upper() -> String {
    let raw = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let prefix: String = raw.trim().chars().take(2).collect();
    if prefix.len() == 2 && prefix.as_bytes()[1] == b':' {
        prefix.to_ascii_uppercase()
    } else {
        "C:".to_string()
    }
}

fn query_volume_mount_points(vol_guid_with_slash: &str) -> Vec<String> {
    unsafe {
        let vol_w = to_wide_nul(vol_guid_with_slash);
        let mut buf = vec![0u16; 512];
        let mut return_len = 0u32;

        let ok = GetVolumePathNamesForVolumeNameW(
            PCWSTR(vol_w.as_ptr()),
            Some(&mut buf),
            &mut return_len,
        );
        if ok.is_err() {
            if windows::Win32::Foundation::GetLastError() == ERROR_MORE_DATA
                && return_len as usize > buf.len()
            {
                buf.resize(return_len as usize + 16, 0);
                if GetVolumePathNamesForVolumeNameW(
                    PCWSTR(vol_w.as_ptr()),
                    Some(&mut buf),
                    &mut return_len,
                )
                .is_err()
                {
                    return Vec::new();
                }
            } else {
                return Vec::new();
            }
        }

        let mut out = Vec::new();
        let mut start = 0usize;
        let max_len = (return_len as usize).min(buf.len());
        while start < max_len && buf[start] != 0 {
            let mut end = start;
            while end < max_len && buf[end] != 0 {
                end += 1;
            }
            let s = String::from_utf16_lossy(&buf[start..end]);
            if !s.is_empty() {
                out.push(s);
            }
            start = end + 1;
        }
        out
    }
}

fn query_volume_label(vol_guid_with_slash: &str) -> Option<String> {
    unsafe {
        let vol_w = to_wide_nul(vol_guid_with_slash);
        let mut label_buf = [0u16; 261];
        if GetVolumeInformationW(
            PCWSTR(vol_w.as_ptr()),
            Some(&mut label_buf),
            None,
            None,
            None,
            None,
        )
        .is_err()
        {
            return None;
        }
        let end = label_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(label_buf.len());
        let label = String::from_utf16_lossy(&label_buf[..end]).trim().to_string();
        if label.is_empty() {
            None
        } else {
            Some(label)
        }
    }
}

fn is_volume_usb_storage(vol_guid_with_slash: &str, mount_points: &[String]) -> bool {
    let sys_drive = system_drive_prefix_upper();
    for mp in mount_points {
        if mp.trim().to_ascii_uppercase().starts_with(&sys_drive) {
            return false;
        }
    }

    unsafe {
        let vol_w = to_wide_nul(vol_guid_with_slash);
        let drive_type = GetDriveTypeW(PCWSTR(vol_w.as_ptr()));
        if drive_type == DRIVE_REMOVABLE_CONST {
            return true;
        }

        // Portable USB SSDs often report DRIVE_FIXED; open volume device with dwDesiredAccess = 0
        // (no elevation required) and check STORAGE_DEVICE_DESCRIPTOR.BusType == BusTypeUsb.
        let device_path = vol_guid_with_slash.trim_end_matches('\\');
        let dev_w = to_wide_nul(device_path);
        let Ok(handle) = CreateFileW(
            PCWSTR(dev_w.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        ) else {
            return false;
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return false;
        }

        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut out_buf = [0u8; 512];
        let mut bytes_returned = 0u32;
        let ioctl_ok = DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr() as *mut std::ffi::c_void,
            out_buf.len() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        ) != 0;
        let _ = CloseHandle(handle);

        if !ioctl_ok || (bytes_returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>()
        {
            return false;
        }

        let desc = &*(out_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR);
        desc.BusType == BusTypeUsb
    }
}

fn enumerate_local_usb_volumes() -> Vec<(String, Vec<String>)> {
    let mut results = Vec::new();
    unsafe {
        let mut name_buf = [0u16; 512];
        let Ok(find_handle) = FindFirstVolumeW(&mut name_buf) else {
            return results;
        };
        if find_handle == INVALID_HANDLE_VALUE || find_handle.is_invalid() {
            return results;
        }

        loop {
            let end = name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(name_buf.len());
            let vol_path = normalize_volume_guid_path(&String::from_utf16_lossy(&name_buf[..end]));
            let mount_points = query_volume_mount_points(&vol_path);
            if is_volume_usb_storage(&vol_path, &mount_points) {
                results.push((vol_path, mount_points));
            }

            name_buf.fill(0);
            if FindNextVolumeW(find_handle, &mut name_buf).is_err() {
                let err = windows::Win32::Foundation::GetLastError();
                if err == ERROR_NO_MORE_FILES {
                    break;
                }
                break;
            }
        }

        let _ = FindVolumeClose(find_handle);
    }
    results
}

fn switchenv_dir_on_volume(volume_guid_path: &str) -> PathBuf {
    PathBuf::from(normalize_volume_guid_path(volume_guid_path)).join(USB_HIDDEN_DIR_NAME)
}

fn key_slot_path_on_volume(volume_guid_path: &str, normalized_key_id: &str) -> PathBuf {
    switchenv_dir_on_volume(volume_guid_path).join(format!("{}.key", normalized_key_id))
}

fn transfer_bundle_path_on_volume(volume_guid_path: &str, normalized_key_id: &str) -> PathBuf {
    switchenv_dir_on_volume(volume_guid_path)
        .join(format!("transfer_{}.swenvkey", normalized_key_id))
}

fn ensure_switchenv_dir_and_meta(volume_guid_path: &str) -> Result<PathBuf, String> {
    let dir = switchenv_dir_on_volume(volume_guid_path);
    std::fs::create_dir_all(&dir).map_err(|e| {
        if is_en() {
            format!(
                "Failed to create hidden key directory on USB volume ({}): {}",
                dir.display(),
                e
            )
        } else {
            format!("在 U 盘隐藏卷创建密钥目录失败（{}）：{}", dir.display(), e)
        }
    })?;

    // Best-effort mark `.switchenv` with FILE_ATTRIBUTE_HIDDEN
    unsafe {
        let dir_w = to_wide_nul(&dir.to_string_lossy());
        let attrs = GetFileAttributesW(PCWSTR(dir_w.as_ptr()));
        if attrs != u32::MAX && (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            let _ = SetFileAttributesW(
                PCWSTR(dir_w.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(attrs | FILE_ATTRIBUTE_HIDDEN.0),
            );
        }
    }

    let meta_path = dir.join(USB_META_FILE_NAME);
    if !meta_path.exists() {
        let meta_json = serde_json::json!({
            "format": "SwitchEnvUsbHiddenVolume",
            "version": 1,
            "created_at": chrono::Utc::now().to_rfc3339(),
        });
        let _ = std::fs::write(
            &meta_path,
            serde_json::to_vec_pretty(&meta_json).unwrap_or_default(),
        );
    }

    Ok(dir)
}

fn atomic_write_bytes(target: &Path, data: &[u8]) -> Result<(), String> {
    let parent = target.parent().ok_or_else(|| "Invalid target path".to_string())?;
    let tmp_path = parent.join(format!(
        ".tmp_{}",
        Uuid::new_v4().simple()
    ));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path).map_err(|e| {
            if is_en() {
                format!("Failed to write file on USB volume: {}", e)
            } else {
                format!("写入 U 盘隐藏卷临时文件失败：{}", e)
            }
        })?;
        f.write_all(data).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            if is_en() {
                format!("Failed to write data to USB volume: {}", e)
            } else {
                format!("写入 U 盘隐藏卷数据失败：{}", e)
            }
        })?;
        let _ = f.sync_all();
    }
    // Prefer atomic in-place replacement (`MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)`) first
    // so an untimely USB unplug or power loss never leaves the target missing.
    if std::fs::rename(&tmp_path, target).is_ok() {
        return Ok(());
    }
    if target.exists() {
        let _ = std::fs::remove_file(target);
    }
    std::fs::rename(&tmp_path, target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        if is_en() {
            format!("Failed to commit file on USB volume: {}", e)
        } else {
            format!("落盘保存 U 盘隐藏卷文件失败：{}", e)
        }
    })
}

/// Scan all currently attached USB volumes (including drive-letterless GPT hidden partitions)
/// without UAC and list every volume that either carries volume label `SWENVKEY` or has a
/// `.switchenv` directory, along with its key IDs and cross-PC transfer bundle paths.
pub fn list_usb_hidden_volumes() -> Vec<UsbHiddenVolumeInfo> {
    let mut infos = Vec::new();
    for (vol_guid_path, mount_points) in enumerate_local_usb_volumes() {
        let dir = switchenv_dir_on_volume(&vol_guid_path);
        let has_switchenv_dir = dir.is_dir();
        let volume_label = query_volume_label(&vol_guid_path);
        let is_swenvkey_label = volume_label
            .as_deref()
            .map(|l| l.eq_ignore_ascii_case(USB_VOLUME_LABEL))
            .unwrap_or(false);

        if !has_switchenv_dir && !is_swenvkey_label {
            continue;
        }

        let mut key_ids = Vec::new();
        let mut transfer_bundle_paths = Vec::new();

        if has_switchenv_dir {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let lower = fname.to_ascii_lowercase();
                    if lower.ends_with(".key") {
                        let stem = &fname[..fname.len() - 4];
                        let norm = normalize_key_id(stem);
                        if !norm.is_empty() && !key_ids.contains(&norm) {
                            key_ids.push(norm);
                        }
                    } else if lower.starts_with("transfer_") && lower.ends_with(".swenvkey") {
                        transfer_bundle_paths.push(path);
                    }
                }
            }
        }

        key_ids.sort();
        transfer_bundle_paths.sort();

        infos.push(UsbHiddenVolumeInfo {
            volume_guid_path: vol_guid_path,
            volume_label,
            mount_points,
            has_switchenv_dir,
            key_ids,
            transfer_bundle_paths,
        });
    }
    infos
}

/// Locate and read the 32-byte USB key slot (`s_usb`) matching `key_id` across all attached USB volumes.
pub fn find_usb_key_secret(key_id: &str) -> Option<FoundUsbKeySecret> {
    let norm = normalize_key_id(key_id);
    if norm.is_empty() {
        return None;
    }

    for (vol_guid_path, mount_points) in enumerate_local_usb_volumes() {
        let dir = switchenv_dir_on_volume(&vol_guid_path);
        if !dir.is_dir() {
            continue;
        }

        // Check canonical `<NORM>.key` first, then fallback to case/hyphen-insensitive scan in `.switchenv`.
        let direct_path = key_slot_path_on_volume(&vol_guid_path, &norm);
        let candidate_key_file = if direct_path.is_file() {
            Some(direct_path)
        } else {
            std::fs::read_dir(&dir).ok().and_then(|entries| {
                entries
                    .flatten()
                    .map(|e| e.path())
                    .find(|p| {
                        p.is_file()
                            && p.extension()
                                .and_then(|ext| ext.to_str())
                                .map(|ext| ext.eq_ignore_ascii_case("key"))
                                .unwrap_or(false)
                            && p.file_stem()
                                .and_then(|s| s.to_str())
                                .map(|s| normalize_key_id(s) == norm)
                                .unwrap_or(false)
                    })
            })
        };

        let Some(key_file) = candidate_key_file else {
            continue;
        };

        let Ok(raw_bytes) = std::fs::read(&key_file) else {
            continue;
        };
        let raw_zeroizing = Zeroizing::new(raw_bytes);
        let Ok(secret) = decode_usb_key_slot(&raw_zeroizing) else {
            continue;
        };

        let bundle_candidate = transfer_bundle_path_on_volume(&vol_guid_path, &norm);
        let found_bundle = if bundle_candidate.is_file() {
            Some(bundle_candidate)
        } else {
            std::fs::read_dir(&dir).ok().and_then(|entries| {
                entries.flatten().map(|e| e.path()).find(|p| {
                    if !p.is_file() {
                        return false;
                    }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                        return false;
                    };
                    let lower = name.to_ascii_lowercase();
                    if !(lower.starts_with("transfer_") && lower.ends_with(".swenvkey")) {
                        return false;
                    }
                    let inner = &name[9..name.len() - 9];
                    normalize_key_id(inner) == norm
                })
            })
        };

        let volume_label = query_volume_label(&vol_guid_path);
        return Some(FoundUsbKeySecret {
            volume_guid_path: vol_guid_path,
            volume_label,
            mount_points,
            secret,
            has_transfer_bundle: found_bundle.is_some(),
            transfer_bundle_path: found_bundle,
        });
    }

    None
}

/// Write a 32-byte USB key slot (`b"SWUSBK01" + secret`) into `<volume_guid_path>\.switchenv\<KEY_ID>.key`.
pub fn write_usb_key_slot(
    volume_guid_path: &str,
    key_id: &str,
    secret: &[u8; 32],
) -> Result<(), String> {
    let norm = normalize_key_id(key_id);
    if norm.is_empty() {
        return Err(tr("无效的 U 盘密钥 ID", "Invalid USB key ID").to_string());
    }
    ensure_switchenv_dir_and_meta(volume_guid_path)?;
    let encoded = encode_usb_key_slot(secret);
    let slot_path = key_slot_path_on_volume(volume_guid_path, &norm);
    atomic_write_bytes(&slot_path, &encoded)
}

/// Write a cross-PC encrypted transfer bundle into
/// `<volume_guid_path>\.switchenv\transfer_<KEY_ID>.swenvkey`.
pub fn write_usb_transfer_bundle(
    volume_guid_path: &str,
    key_id: &str,
    data: &[u8],
) -> Result<PathBuf, String> {
    let norm = normalize_key_id(key_id);
    if norm.is_empty() {
        return Err(tr("无效的 U 盘密钥 ID", "Invalid USB key ID").to_string());
    }
    ensure_switchenv_dir_and_meta(volume_guid_path)?;
    let bundle_path = transfer_bundle_path_on_volume(volume_guid_path, &norm);
    atomic_write_bytes(&bundle_path, data)?;
    Ok(bundle_path)
}

/// Read `<volume_guid_path>\.switchenv\transfer_<KEY_ID>.swenvkey`.
pub fn read_usb_transfer_bundle(volume_guid_path: &str, key_id: &str) -> Result<Vec<u8>, String> {
    let norm = normalize_key_id(key_id);
    if norm.is_empty() {
        return Err(tr("无效的 U 盘密钥 ID", "Invalid USB key ID").to_string());
    }
    let direct = transfer_bundle_path_on_volume(volume_guid_path, &norm);
    if direct.is_file() {
        return std::fs::read(&direct).map_err(|e| {
            if is_en() {
                format!("Failed to read USB transfer bundle: {}", e)
            } else {
                format!("读取 U 盘跨机迁移包失败：{}", e)
            }
        });
    }

    let dir = switchenv_dir_on_volume(volume_guid_path);
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("transfer_")
                && lower.ends_with(".swenvkey")
                && normalize_key_id(&name[9..name.len() - 9]) == norm
            {
                return std::fs::read(&p).map_err(|e| {
                    if is_en() {
                        format!("Failed to read USB transfer bundle: {}", e)
                    } else {
                        format!("读取 U 盘跨机迁移包失败：{}", e)
                    }
                });
            }
        }
    }

    Err(tr(
        "U 盘隐藏分区中未找到对应的跨电脑迁移包",
        "No matching cross-PC transfer bundle found on the USB hidden volume",
    )
    .to_string())
}

/// Delete `<volume_guid_path>\.switchenv\transfer_<KEY_ID>.swenvkey` if present.
pub fn delete_usb_transfer_bundle(volume_guid_path: &str, key_id: &str) -> Result<(), String> {
    let norm = normalize_key_id(key_id);
    if norm.is_empty() {
        return Err(tr("无效的 U 盘密钥 ID", "Invalid USB key ID").to_string());
    }
    let direct = transfer_bundle_path_on_volume(volume_guid_path, &norm);
    if direct.exists() {
        std::fs::remove_file(&direct).map_err(|e| {
            if is_en() {
                format!("Failed to remove USB transfer bundle: {}", e)
            } else {
                format!("删除 U 盘跨机迁移包失败：{}", e)
            }
        })?;
    }
    Ok(())
}

// ============================================================================
// 3. Physical USB Disk Discovery & Hidden Partition Provisioning
// ============================================================================

const MB: u64 = 1024 * 1024;
const MIN_USB_DISK_SIZE_BYTES: u64 = 64 * MB;
const TAIL_UNALLOCATED_THRESHOLD_BYTES: u64 = 20 * MB;
const NTFS_FREE_SHRINK_THRESHOLD_BYTES: u64 = 64 * MB;

/// Recommended provisioning strategy for writing a hidden `SWENVKEY` partition on a USB disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsbProvisionStrategy {
    /// An existing drive-letterless `SWENVKEY` (or `.switchenv`) hidden volume is already present
    /// on this USB drive -> reuse directly with 0 UAC prompts.
    ReuseHiddenVolume {
        volume_guid_path: String,
    },
    /// Carve a 16 MB FAT32 hidden partition at the end of the drive without losing user files
    /// (`partition_number == 0` uses >= 20 MB existing trailing unallocated space; otherwise shrinks
    /// the last NTFS partition when >= 64 MB is free). Requires 1 UAC prompt.
    ShrinkTail16Mb {
        partition_number: u32,
        drive_letter: Option<String>,
    },
    /// Rebuild the USB drive as a dual-partition GPT layout (front exFAT normal data volume +
    /// tail 16 MB FAT32 `SWENVKEY` hidden volume with GPT `0x8000000000000000` `NO_DRIVE_LETTER`).
    /// Wipes existing files on the USB drive; requires explicit user confirmation + 1 UAC prompt.
    RepartitionDualGpt {
        drive_letters: Vec<String>,
    },
}

impl UsbProvisionStrategy {
    pub fn requires_uac(&self) -> bool {
        !matches!(self, UsbProvisionStrategy::ReuseHiddenVolume { .. })
    }

    pub fn is_destructive(&self) -> bool {
        matches!(self, UsbProvisionStrategy::RepartitionDualGpt { .. })
    }
}

/// Physical USB disk candidate eligible for SwitchEnv hidden-volume key provisioning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDiskCandidate {
    pub disk_number: u32,
    pub friendly_name: String,
    pub total_size_bytes: u64,
    pub partition_style: String,
    pub drive_letters: Vec<String>,
    pub strategy: UsbProvisionStrategy,
}

impl UsbDiskCandidate {
    pub fn display_title(&self) -> String {
        let size_gb = (self.total_size_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        let letters = if self.drive_letters.is_empty() {
            tr("无盘符", "No letter").to_string()
        } else {
            self.drive_letters.join(", ")
        };
        format!(
            "Disk {} · {} ({:.1} GB) [{}]",
            self.disk_number, self.friendly_name, size_gb, letters
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
struct PsPartitionRecord {
    #[serde(default)]
    partition_number: u32,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    drive_letter: String,
    #[serde(default)]
    access_paths: Vec<String>,
    #[serde(default)]
    file_system: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    size_remaining: u64,
    #[serde(default)]
    has_switchenv_dir: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct PsDiskRecord {
    disk_number: u32,
    #[serde(default)]
    friendly_name: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    bus_type: String,
    #[serde(default)]
    is_system: bool,
    #[serde(default)]
    is_boot: bool,
    #[serde(default)]
    is_read_only: bool,
    #[serde(default)]
    partition_style: String,
    #[serde(default)]
    partitions: Vec<PsPartitionRecord>,
}

fn find_powershell_exe() -> PathBuf {
    if let Some(sys_root) = std::env::var_os("SystemRoot") {
        let candidate = PathBuf::from(sys_root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("powershell.exe")
}

fn run_hidden_powershell(script: &str) -> Result<String, String> {
    let full_script = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; {}",
        script
    );
    let output = std::process::Command::new(find_powershell_exe())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &full_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| {
            if is_en() {
                format!("Failed to invoke Windows PowerShell storage query: {}", e)
            } else {
                format!("调用 Windows PowerShell 存储服务失败：{}", e)
            }
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(if is_en() {
            format!("Storage operation failed: {}", detail)
        } else {
            format!("存储操作执行失败：{}", detail)
        });
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn extract_volume_guid_from_access_paths(access_paths: &[String]) -> Option<String> {
    access_paths.iter().find_map(|ap| {
        let trimmed = ap.trim();
        if trimmed.len() > 11 && trimmed[..11].eq_ignore_ascii_case(r"\\?\Volume{") {
            Some(normalize_volume_guid_path(trimmed))
        } else {
            None
        }
    })
}

fn normalize_drive_letter_tag(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_end_matches('\\')
        .trim_end_matches(':')
        .trim();
    if trimmed.len() == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic() {
        Some(format!("{}:", trimmed.to_ascii_uppercase()))
    } else {
        None
    }
}

fn disk_passes_safety_filter(d: &PsDiskRecord, sys_drive_upper: &str) -> bool {
    if !d.bus_type.trim().eq_ignore_ascii_case("USB") {
        return false;
    }
    if d.is_system || d.is_boot || d.is_read_only {
        return false;
    }
    if d.size < MIN_USB_DISK_SIZE_BYTES {
        return false;
    }
    for p in &d.partitions {
        if let Some(dl) = normalize_drive_letter_tag(&p.drive_letter) {
            if dl.eq_ignore_ascii_case(sys_drive_upper) {
                return false;
            }
        }
        for ap in &p.access_paths {
            if ap.trim().to_ascii_uppercase().starts_with(sys_drive_upper) {
                return false;
            }
        }
    }
    true
}

fn compute_provision_strategy(d: &PsDiskRecord) -> (Vec<String>, UsbProvisionStrategy) {
    let mut drive_letters = Vec::new();
    for p in &d.partitions {
        if let Some(dl) = normalize_drive_letter_tag(&p.drive_letter) {
            if !drive_letters.contains(&dl) {
                drive_letters.push(dl);
            }
        }
    }
    drive_letters.sort();

    // 1. ReuseHiddenVolume: drive-letterless `SWENVKEY` partition or any partition already containing `.switchenv`.
    for p in &d.partitions {
        if let Some(vol_guid) = extract_volume_guid_from_access_paths(&p.access_paths) {
            let has_letter = normalize_drive_letter_tag(&p.drive_letter).is_some();
            let is_swenvkey = p.label.trim().eq_ignore_ascii_case(USB_VOLUME_LABEL);
            if p.has_switchenv_dir || (is_swenvkey && !has_letter) {
                return (
                    drive_letters,
                    UsbProvisionStrategy::ReuseHiddenVolume {
                        volume_guid_path: vol_guid,
                    },
                );
            }
        }
    }

    // 2. ShrinkTail16Mb: either >= 20 MB unallocated tail space, or last partition is NTFS with >= 64 MB free.
    let is_mbr = d.partition_style.trim().eq_ignore_ascii_case("MBR");
    let is_raw = d.partition_style.trim().eq_ignore_ascii_case("RAW");
    let can_add_partition = !is_raw && (!is_mbr || d.partitions.len() < 4);

    if can_add_partition && !d.partitions.is_empty() {
        let mut sorted = d.partitions.clone();
        sorted.sort_by_key(|p| p.offset);
        if let Some(last) = sorted.last() {
            let last_end = last.offset.saturating_add(last.size);
            let tail_unallocated = d.size.saturating_sub(last_end);
            if tail_unallocated >= TAIL_UNALLOCATED_THRESHOLD_BYTES {
                return (
                    drive_letters,
                    UsbProvisionStrategy::ShrinkTail16Mb {
                        partition_number: 0,
                        drive_letter: None,
                    },
                );
            }

            if last.file_system.trim().eq_ignore_ascii_case("NTFS")
                && last.size_remaining >= NTFS_FREE_SHRINK_THRESHOLD_BYTES
                && last.size >= NTFS_FREE_SHRINK_THRESHOLD_BYTES
            {
                return (
                    drive_letters,
                    UsbProvisionStrategy::ShrinkTail16Mb {
                        partition_number: last.partition_number,
                        drive_letter: normalize_drive_letter_tag(&last.drive_letter),
                    },
                );
            }
        }
    }

    // 3. Fallback: RepartitionDualGpt (front exFAT data partition + tail 16 MB hidden FAT32 `SWENVKEY`).
    let letters_copy = drive_letters.clone();
    (
        drive_letters,
        UsbProvisionStrategy::RepartitionDualGpt {
            drive_letters: letters_copy,
        },
    )
}

fn query_ps_usb_disk_records(filter_disk_number: Option<u32>) -> Result<Vec<PsDiskRecord>, String> {
    let disk_filter_clause = match filter_disk_number {
        Some(dn) => format!("Get-Disk -Number {} -ErrorAction SilentlyContinue", dn),
        None => "Get-Disk -ErrorAction SilentlyContinue".to_string(),
    };

    let ps_script = format!(
        r#"
$disks = @({filter} | Where-Object {{ $_ -ne $null -and $_.BusType -eq 'USB' }})
$out = @()
foreach ($d in $disks) {{
    $parts = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue)
    $pList = @()
    foreach ($p in $parts) {{
        $v = Get-Volume -Partition $p -ErrorAction SilentlyContinue | Select-Object -First 1
        $dl = ''
        if ($p.DriveLetter) {{ $dl = [string]$p.DriveLetter }}
        $aps = @()
        if ($p.AccessPaths) {{ $aps = @($p.AccessPaths | ForEach-Object {{ [string]$_ }}) }}
        $fs = ''
        $lbl = ''
        $rem = [uint64]0
        if ($v) {{
            if ($v.FileSystem) {{ $fs = [string]$v.FileSystem }}
            elseif ($v.FileSystemType) {{ $fs = [string]$v.FileSystemType }}
            if ($v.FileSystemLabel) {{ $lbl = [string]$v.FileSystemLabel }}
            if ($v.SizeRemaining -ne $null) {{ $rem = [uint64]$v.SizeRemaining }}
        }}
        $pList += [PSCustomObject]@{{
            partition_number = [uint32]$p.PartitionNumber
            offset           = [uint64]$p.Offset
            size             = [uint64]$p.Size
            drive_letter     = $dl
            access_paths     = $aps
            file_system      = $fs
            label            = $lbl
            size_remaining   = $rem
        }}
    }}
    $out += [PSCustomObject]@{{
        disk_number     = [uint32]$d.Number
        friendly_name   = [string]$d.FriendlyName
        size            = [uint64]$d.Size
        bus_type        = [string]$d.BusType
        is_system       = [bool]$d.IsSystem
        is_boot         = [bool]$d.IsBoot
        is_read_only    = [bool]$d.IsReadOnly
        partition_style = [string]$d.PartitionStyle
        partitions      = $pList
    }}
}}
ConvertTo-Json -InputObject @($out) -Depth 6 -Compress
"#,
        filter = disk_filter_clause
    );

    let json_text = run_hidden_powershell(&ps_script)?;
    if json_text.is_empty() {
        return Ok(Vec::new());
    }

    let mut records: Vec<PsDiskRecord> = if json_text.starts_with('[') {
        serde_json::from_str(&json_text).map_err(|e| {
            if is_en() {
                format!("Failed to parse USB disk metadata: {}", e)
            } else {
                format!("解析 U 盘存储信息失败：{}", e)
            }
        })?
    } else {
        let single: PsDiskRecord = serde_json::from_str(&json_text).map_err(|e| {
            if is_en() {
                format!("Failed to parse USB disk metadata: {}", e)
            } else {
                format!("解析 U 盘存储信息失败：{}", e)
            }
        })?;
        vec![single]
    };

    // Populate `has_switchenv_dir` directly in user mode via `\\?\Volume{GUID}\.switchenv`
    for rec in &mut records {
        for part in &mut rec.partitions {
            if let Some(vol_guid) = extract_volume_guid_from_access_paths(&part.access_paths) {
                part.has_switchenv_dir = switchenv_dir_on_volume(&vol_guid).is_dir();
            }
        }
    }

    Ok(records)
}

/// Discover attached physical USB disks and compute the recommended hidden-partition
/// provisioning strategy for each disk.
///
/// Strictly enforces safety filters: `BusType == "USB"`, `!IsSystem`, `!IsBoot`, `!IsReadOnly`,
/// and never includes `%SystemDrive%` (e.g. `C:`).
pub fn list_usb_disks() -> Result<Vec<UsbDiskCandidate>, String> {
    let sys_drive = system_drive_prefix_upper();
    let records = query_ps_usb_disk_records(None)?;

    let mut candidates = Vec::new();
    for rec in records {
        if !disk_passes_safety_filter(&rec, &sys_drive) {
            continue;
        }
        let (drive_letters, strategy) = compute_provision_strategy(&rec);
        let friendly = if rec.friendly_name.trim().is_empty() {
            "USB Flash Drive".to_string()
        } else {
            rec.friendly_name.trim().to_string()
        };
        candidates.push(UsbDiskCandidate {
            disk_number: rec.disk_number,
            friendly_name: friendly,
            total_size_bytes: rec.size,
            partition_style: rec.partition_style.trim().to_string(),
            drive_letters,
            strategy,
        });
    }

    candidates.sort_by_key(|c| c.disk_number);
    Ok(candidates)
}

/// Temporary IPC request written to `%LOCALAPPDATA%\SwitchEnv\` when invoking `--usb-provision`.
/// Intentionally NEVER contains `secret` or any cryptographic key material.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UsbProvisionRequest {
    disk_number: u32,
    expected_size: u64,
    strategy: UsbProvisionStrategy,
    allow_repartition_wipe: bool,
}

struct TempFilesGuard {
    paths: Vec<PathBuf>,
}

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn local_appdata_switchenv_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| {
            tr(
                "无法定位 LOCALAPPDATA 数据目录",
                "Failed to locate LOCALAPPDATA directory",
            )
            .to_string()
        })?;
    let dir = base.join("SwitchEnv");
    std::fs::create_dir_all(&dir).map_err(|e| {
        if is_en() {
            format!("Failed to create SwitchEnv appdata directory: {}", e)
        } else {
            format!("创建 SwitchEnv 数据目录失败：{}", e)
        }
    })?;
    Ok(dir)
}

fn remove_drive_letter_mount_points(access_paths: &[String]) {
    for ap in access_paths {
        let trimmed = ap.trim();
        if trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
        {
            let mount_point = format!("{}\\", &trimmed[..2]);
            let mp_w = to_wide_nul(&mount_point);
            unsafe {
                let _ = DeleteVolumeMountPointW(PCWSTR(mp_w.as_ptr()));
            }
        }
    }
}

fn apply_gpt_no_drive_letter_via_diskpart(
    disk_number: u32,
    partition_number: u32,
) -> Result<(), String> {
    let dir = local_appdata_switchenv_dir().unwrap_or_else(|_| std::env::temp_dir());
    let script_path = dir.join(format!("dp_gpt_hide_{}.txt", Uuid::new_v4().simple()));
    let _guard = TempFilesGuard {
        paths: vec![script_path.clone()],
    };

    let script_content = format!(
        "select disk {}\r\nselect partition {}\r\ngpt attributes=0x8000000000000000\r\nremove noerr\r\nexit\r\n",
        disk_number, partition_number
    );
    std::fs::write(&script_path, script_content).map_err(|e| {
        if is_en() {
            format!("Failed to prepare diskpart script: {}", e)
        } else {
            format!("生成 diskpart 隐藏属性脚本失败：{}", e)
        }
    })?;

    let output = std::process::Command::new("diskpart.exe")
        .args(["/s", &script_path.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| {
            if is_en() {
                format!("Failed to invoke diskpart.exe: {}", e)
            } else {
                format!("调用 diskpart.exe 设置 GPT 隐藏属性失败：{}", e)
            }
        })?;

    if !output.status.success() {
        let out_str = String::from_utf8_lossy(&output.stdout);
        let err_str = String::from_utf8_lossy(&output.stderr);
        return Err(if is_en() {
            format!("diskpart failed: {} {}", out_str.trim(), err_str.trim())
        } else {
            format!("diskpart 设置无盘符属性失败：{} {}", out_str.trim(), err_str.trim())
        });
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct PsCreatedHiddenPart {
    partition_number: u32,
    partition_style: String,
    access_paths: Vec<String>,
}

fn execute_elevated_provision(req: &UsbProvisionRequest) -> Result<String, String> {
    if !crate::platform::windows::is_process_elevated() {
        return Err(tr(
            "创建 U 盘隐藏分区需要管理员权限",
            "Administrator privileges are required to provision the USB hidden partition",
        )
        .to_string());
    }

    // Strict elevated-side re-verification against live system state (defense against TOCTOU / disk swap).
    let sys_drive = system_drive_prefix_upper();
    let matched = query_ps_usb_disk_records(Some(req.disk_number))?;
    let Some(live_disk) = matched.into_iter().find(|d| d.disk_number == req.disk_number) else {
        return Err(tr(
            "未找到目标 USB 磁盘（可能已拔出或非 USB 存储设备）",
            "Target USB disk was not found (it may have been unplugged or is not a USB device)",
        )
        .to_string());
    };

    if !disk_passes_safety_filter(&live_disk, &sys_drive) {
        return Err(tr(
            "安全拦截：目标磁盘未通过 USB 非系统盘校验，已中止分区操作",
            "Safety block: target disk failed non-system USB verification; operation aborted",
        )
        .to_string());
    }

    if live_disk.size != req.expected_size {
        return Err(tr(
            "安全拦截：目标 USB 磁盘容量与请求不一致（可能发生了设备拔插变更），已中止操作",
            "Safety block: target USB disk size does not match expected size; operation aborted",
        )
        .to_string());
    }

    let created_json = match &req.strategy {
        UsbProvisionStrategy::ReuseHiddenVolume { volume_guid_path } => {
            return Ok(normalize_volume_guid_path(volume_guid_path));
        }
        UsbProvisionStrategy::ShrinkTail16Mb {
            partition_number, ..
        } => {
            let dn = req.disk_number;
            let pn = *partition_number;
            let ps = format!(
                r#"
$dn = [uint32]{dn}
$pn = [uint32]{pn}
if ($pn -gt 0) {{
    $p = Get-Partition -DiskNumber $dn -PartitionNumber $pn -ErrorAction Stop
    $v = Get-Volume -Partition $p -ErrorAction Stop | Select-Object -First 1
    if (-not $v -or $v.FileSystem -ne 'NTFS') {{
        throw 'Target partition for non-destructive shrink is not NTFS.'
    }}
    $sup = Get-PartitionSupportedSize -DiskNumber $dn -PartitionNumber $pn -ErrorAction Stop
    $targetSize = [uint64]($p.Size - 18MB)
    if ($targetSize -lt [uint64]$sup.SizeMin) {{
        throw 'Insufficient movable free space on NTFS partition to shrink by 18 MB.'
    }}
    Resize-Partition -DiskNumber $dn -PartitionNumber $pn -Size $targetSize -ErrorAction Stop | Out-Null
}}
$hid = New-Partition -DiskNumber $dn -Size 16MB -ErrorAction Stop
try {{
    Format-Volume -Partition $hid -FileSystem FAT -NewFileSystemLabel 'SWENVKEY' -Confirm:$false -Force -ErrorAction Stop | Out-Null
}} catch {{
    Format-Volume -Partition $hid -FileSystem FAT32 -NewFileSystemLabel 'SWENVKEY' -Confirm:$false -Force -ErrorAction Stop | Out-Null
}}
$hidRefreshed = Get-Partition -DiskNumber $dn -PartitionNumber $hid.PartitionNumber -ErrorAction Stop
foreach ($ap in @($hidRefreshed.AccessPaths)) {{
    $s = [string]$ap
    if ($s.Length -ge 2 -and $s[1] -eq ':') {{
        Remove-PartitionAccessPath -DiskNumber $dn -PartitionNumber $hid.PartitionNumber -AccessPath $s -ErrorAction SilentlyContinue
    }}
}}
$hidFinal = Get-Partition -DiskNumber $dn -PartitionNumber $hid.PartitionNumber -ErrorAction Stop
$dNow = Get-Disk -Number $dn -ErrorAction Stop
[PSCustomObject]@{{
    partition_number = [uint32]$hidFinal.PartitionNumber
    partition_style  = [string]$dNow.PartitionStyle
    access_paths     = @($hidFinal.AccessPaths | ForEach-Object {{ [string]$_ }})
}} | ConvertTo-Json -Compress
"#,
                dn = dn,
                pn = pn
            );
            run_hidden_powershell(&ps)?
        }
        UsbProvisionStrategy::RepartitionDualGpt { .. } => {
            if !req.allow_repartition_wipe {
                return Err(tr(
                    "未授权清空并重建 GPT 双分区，操作已中止",
                    "Dual-GPT repartition wipe was not authorized; operation aborted",
                )
                .to_string());
            }
            let dn = req.disk_number;
            let ps = format!(
                r#"
$dn = [uint32]{dn}
$d0 = Get-Disk -Number $dn -ErrorAction Stop
if ($d0.PartitionStyle -ne 'RAW') {{
    Clear-Disk -Number $dn -RemoveData -RemoveOEM -Confirm:$false -ErrorAction Stop
}}
$d1 = Get-Disk -Number $dn -ErrorAction Stop
if ($d1.PartitionStyle -eq 'RAW') {{
    Initialize-Disk -Number $dn -PartitionStyle GPT -ErrorAction Stop | Out-Null
}} elseif ($d1.PartitionStyle -ne 'GPT') {{
    Set-Disk -Number $dn -PartitionStyle GPT -ErrorAction Stop | Out-Null
}}
$d2 = Get-Disk -Number $dn -ErrorAction Stop
if ([uint64]$d2.LargestFreeExtent -lt 24MB) {{
    throw 'Insufficient usable capacity on USB disk after GPT initialization (< 24 MB).'
}}
$frontSize = [uint64]($d2.LargestFreeExtent - 20MB)
$dataPart = New-Partition -DiskNumber $dn -Size $frontSize -AssignDriveLetter -ErrorAction Stop
Format-Volume -Partition $dataPart -FileSystem exFAT -NewFileSystemLabel 'USB_DATA' -Confirm:$false -Force -ErrorAction Stop | Out-Null

$d3 = Get-Disk -Number $dn -ErrorAction Stop
if ($d3.LargestFreeExtent -ge 16MB) {{
    $hid = New-Partition -DiskNumber $dn -Size 16MB -ErrorAction Stop
}} else {{
    $hid = New-Partition -DiskNumber $dn -UseMaximumSize -ErrorAction Stop
}}
try {{
    Format-Volume -Partition $hid -FileSystem FAT -NewFileSystemLabel 'SWENVKEY' -Confirm:$false -Force -ErrorAction Stop | Out-Null
}} catch {{
    Format-Volume -Partition $hid -FileSystem FAT32 -NewFileSystemLabel 'SWENVKEY' -Confirm:$false -Force -ErrorAction Stop | Out-Null
}}
$hidRefreshed = Get-Partition -DiskNumber $dn -PartitionNumber $hid.PartitionNumber -ErrorAction Stop
foreach ($ap in @($hidRefreshed.AccessPaths)) {{
    $s = [string]$ap
    if ($s.Length -ge 2 -and $s[1] -eq ':') {{
        Remove-PartitionAccessPath -DiskNumber $dn -PartitionNumber $hid.PartitionNumber -AccessPath $s -ErrorAction SilentlyContinue
    }}
}}
$hidFinal = Get-Partition -DiskNumber $dn -PartitionNumber $hid.PartitionNumber -ErrorAction Stop
[PSCustomObject]@{{
    partition_number = [uint32]$hidFinal.PartitionNumber
    partition_style  = 'GPT'
    access_paths     = @($hidFinal.AccessPaths | ForEach-Object {{ [string]$_ }})
}} | ConvertTo-Json -Compress
"#,
                dn = dn
            );
            run_hidden_powershell(&ps)?
        }
    };

    let created: PsCreatedHiddenPart = serde_json::from_str(&created_json).map_err(|e| {
        if is_en() {
            format!("Failed to parse newly created hidden partition info: {}", e)
        } else {
            format!("解析新建隐藏分区结果失败：{}", e)
        }
    })?;

    // Remove any remaining drive letter mount point while keeping `\\?\Volume{GUID}\` mounted.
    remove_drive_letter_mount_points(&created.access_paths);

    // On GPT disks, apply `0x8000000000000000` (`NO_DRIVE_LETTER`) so other PCs also keep it hidden.
    if created.partition_style.trim().eq_ignore_ascii_case("GPT") {
        apply_gpt_no_drive_letter_via_diskpart(req.disk_number, created.partition_number)?;
    }

    let vol_guid = extract_volume_guid_from_access_paths(&created.access_paths).ok_or_else(|| {
        tr(
            "隐藏分区已创建，但未能读取其 Volume GUID 路径",
            "Hidden partition was created, but its Volume GUID path could not be resolved",
        )
        .to_string()
    })?;

    Ok(vol_guid)
}

/// Elevated CLI entrypoint invoked when `switchenv.exe --usb-provision <req_path> <res_path>` runs.
///
/// Re-validates that the target `DiskNumber` is a non-system, non-boot `USB` disk matching
/// `expected_size`, executes the requested hidden-partition provisioning, and writes the
/// resulting `\\?\Volume{...}\` path to `res_path`.
pub fn run_elevated_usb_provision_cli(req_path: &Path, res_path: &Path) -> Result<(), String> {
    let raw = std::fs::read_to_string(req_path).map_err(|e| {
        let msg = if is_en() {
            format!("Failed to read USB provision request file: {}", e)
        } else {
            format!("读取 U 盘分区请求文件失败：{}", e)
        };
        let _ = std::fs::write(res_path, format!("ERROR: {}", msg));
        msg
    })?;

    let req: UsbProvisionRequest = serde_json::from_str(&raw).map_err(|e| {
        let msg = if is_en() {
            format!("Invalid USB provision request JSON: {}", e)
        } else {
            format!("U 盘分区请求格式无效：{}", e)
        };
        let _ = std::fs::write(res_path, format!("ERROR: {}", msg));
        msg
    })?;

    match execute_elevated_provision(&req) {
        Ok(vol_guid_path) => {
            std::fs::write(res_path, &vol_guid_path).map_err(|e| {
                if is_en() {
                    format!("Failed to write provision result file: {}", e)
                } else {
                    format!("写入 U 盘隐藏卷结果路径失败：{}", e)
                }
            })?;
            Ok(())
        }
        Err(err_msg) => {
            let _ = std::fs::write(res_path, format!("ERROR: {}", err_msg));
            Err(err_msg)
        }
    }
}

/// Provision (or reuse) the 16 MB hidden `SWENVKEY` volume on `disk` and write `(key_id, secret)`
/// into `<volume_guid_path>\.switchenv\<KEY_ID>.key`, returning the hidden volume's `\\?\Volume{...}\` path.
///
/// Security guarantee: `secret` is NEVER written to temporary IPC files or passed via CLI arguments.
/// Only partition metadata runs elevated; `secret` is written directly in user mode after provisioning.
pub fn provision_and_write_usb_key(
    disk: &UsbDiskCandidate,
    allow_repartition_wipe: bool,
    key_id: &str,
    secret: &[u8; 32],
) -> Result<String, String> {
    let norm = normalize_key_id(key_id);
    if norm.is_empty() {
        return Err(tr("无效的 U 盘密钥 ID", "Invalid USB key ID").to_string());
    }

    if let UsbProvisionStrategy::ReuseHiddenVolume {
        ref volume_guid_path,
    } = disk.strategy
    {
        let normalized_vol = normalize_volume_guid_path(volume_guid_path);
        write_usb_key_slot(&normalized_vol, &norm, secret)?;
        return Ok(normalized_vol);
    }

    if disk.strategy.is_destructive() && !allow_repartition_wipe {
        return Err(tr(
            "重建 GPT 双分区会清空 U 盘内现有文件，请先勾选确认清空后再执行",
            "Rebuilding dual GPT partitions will erase existing files on the USB drive; please confirm before proceeding",
        )
        .to_string());
    }

    let req = UsbProvisionRequest {
        disk_number: disk.disk_number,
        expected_size: disk.total_size_bytes,
        strategy: disk.strategy.clone(),
        allow_repartition_wipe,
    };

    let volume_guid_path = if crate::platform::windows::is_process_elevated() {
        execute_elevated_provision(&req)?
    } else {
        let dir = local_appdata_switchenv_dir()?;
        let token_id = Uuid::new_v4().simple().to_string();
        let req_path = dir.join(format!("usb_prov_req_{}.json", token_id));
        let res_path = dir.join(format!("usb_prov_res_{}.txt", token_id));
        let _cleanup = TempFilesGuard {
            paths: vec![req_path.clone(), res_path.clone()],
        };

        let req_json = serde_json::to_vec(&req)
            .map_err(|e| format!("Serialize provision request failed: {}", e))?;
        std::fs::write(&req_path, req_json).map_err(|e| {
            if is_en() {
                format!("Failed to write temporary provision request: {}", e)
            } else {
                format!("写入临时分区请求文件失败：{}", e)
            }
        })?;

        let req_str = req_path.to_string_lossy().to_string();
        let res_str = res_path.to_string_lossy().to_string();
        let exit_code = crate::platform::windows::run_self_elevated_and_wait(&[
            "--usb-provision",
            &req_str,
            &res_str,
        ])?;

        let res_text = std::fs::read_to_string(&res_path)
            .unwrap_or_default()
            .trim()
            .to_string();

        if let Some(err_detail) = res_text.strip_prefix("ERROR:") {
            return Err(err_detail.trim().to_string());
        }
        if exit_code != 0 || res_text.is_empty() {
            return Err(if is_en() {
                format!(
                    "Elevated USB partition provisioning failed (exit code {})",
                    exit_code
                )
            } else {
                format!("管理员提权创建 U 盘隐藏分区失败（退出码 {}）", exit_code)
            });
        }
        normalize_volume_guid_path(&res_text)
    };

    // Wait briefly if Windows filesystem mount is settling right after Format-Volume / diskpart.
    let mut last_err = None;
    for attempt in 0..6 {
        match write_usb_key_slot(&volume_guid_path, &norm, secret) {
            Ok(()) => return Ok(volume_guid_path),
            Err(e) => {
                last_err = Some(e);
                if attempt < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        tr(
            "隐藏分区创建成功，但写入密钥槽文件失败",
            "Hidden partition was created, but writing the key slot file failed",
        )
        .to_string()
    }))
}

// ============================================================================
// 4. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_logon_luid_and_wts_timestamps_are_stable_within_session() {
        let luid1 = current_logon_luid().expect("current_logon_luid should succeed");
        let luid2 = current_logon_luid().expect("second current_logon_luid should succeed");
        assert_eq!(luid1, luid2);
        assert_ne!(luid1, [0u8; 8], "Logon session LUID should not be all zeros");

        let ts1 = current_wts_session_timestamps();
        let ts2 = current_wts_session_timestamps();
        assert_eq!(
            ts1, ts2,
            "WTSSessionInfoEx (LogonTime, ConnectTime, DisconnectTime) must remain stable within active session"
        );
    }

    #[test]
    fn volatile_session_key_roundtrip_wts_entropy_tamper_luid_mismatch_and_clear() {
        let test_leaf = format!("VolatileSessionTest_{}", Uuid::new_v4().simple());
        let test_subkey = format!(r"{}\{}", SWITCHENV_PARENT_REG_KEY, test_leaf);
        let luid = current_logon_luid().expect("luid");
        let wts_times = current_wts_session_timestamps();
        let entropy = build_session_entropy(&luid, &wts_times);
        let secret = [0x5Au8; 32];

        // 1. Save and load with matching logon LUID + WTS session timestamps
        save_volatile_session_key_with_entropy(&test_subkey, "slot_a", &secret, &*entropy)
            .expect("save volatile session key");
        let loaded = load_volatile_session_key_with_entropy(&test_subkey, "slot_a", &*entropy)
            .expect("load volatile session key");
        assert_eq!(&*loaded, &secret);

        // 2. Simulated Switch User / RDP Disconnect-Reconnect (SAME Logon LUID, changed ConnectTime/DisconnectTime)
        //    MUST cryptographically invalidate the cached session key!
        let mut reconnected_times = wts_times;
        reconnected_times[8] ^= 0x01; // ConnectTime changed
        let reconnected_entropy = build_session_entropy(&luid, &reconnected_times);
        assert!(
            load_volatile_session_key_with_entropy(
                &test_subkey,
                "slot_a",
                &*reconnected_entropy
            )
            .is_none(),
            "Changed WTS ConnectTime/DisconnectTime must invalidate cached session key even with same LUID"
        );

        let mut disconnected_times = wts_times;
        disconnected_times[16] ^= 0x01; // DisconnectTime changed
        let disconnected_entropy = build_session_entropy(&luid, &disconnected_times);
        assert!(
            load_volatile_session_key_with_entropy(
                &test_subkey,
                "slot_a",
                &*disconnected_entropy
            )
            .is_none(),
            "Changed WTS DisconnectTime must invalidate cached session key"
        );

        // 3. Graceful fallback with all-zero WTS timestamps ([0u8; 24]) roundtrips cleanly
        let zero_times = [0u8; 24];
        let fallback_zero_entropy = build_session_entropy(&luid, &zero_times);
        save_volatile_session_key_with_entropy(
            &test_subkey,
            "slot_zero_ts",
            &secret,
            &*fallback_zero_entropy,
        )
        .expect("save with zero fallback timestamps");
        let loaded_zero = load_volatile_session_key_with_entropy(
            &test_subkey,
            "slot_zero_ts",
            &*fallback_zero_entropy,
        )
        .expect("load with zero fallback timestamps");
        assert_eq!(&*loaded_zero, &secret);

        // 4. Simulated sign-out / new logon session (different LUID) MUST reject,
        //    while UAC split-token linked LUID fallback within the same WTS session MUST succeed.
        let mut different_luid = luid;
        different_luid[0] ^= 0xFF;
        let diff_luid_entropy = build_session_entropy(&different_luid, &wts_times);
        assert!(
            load_volatile_session_key_with_entropy(&test_subkey, "slot_a", &*diff_luid_entropy)
                .is_none(),
            "Mismatched logon session LUID must fail decryption"
        );
        let fallback_loaded = load_volatile_session_key_with_fallback_entropy(
            &test_subkey,
            "slot_a",
            &*diff_luid_entropy,
            Some(&entropy[..]),
        )
        .expect("UAC split-token linked LUID fallback should recover session key");
        assert_eq!(&*fallback_loaded, &secret);
        let mut third_luid = luid;
        third_luid[1] ^= 0x55;
        let third_luid_entropy = build_session_entropy(&third_luid, &wts_times);
        assert!(
            load_volatile_session_key_with_fallback_entropy(
                &test_subkey,
                "slot_a",
                &*diff_luid_entropy,
                Some(&third_luid_entropy[..]),
            )
            .is_none(),
            "When neither primary nor linked entropy matches, load must return None"
        );
        let _ = linked_logon_luid();

        // 5. Tampered registry ciphertext MUST reject
        unsafe {
            let subkey_w = to_wide_nul(&test_subkey);
            let slot_w = to_wide_nul("slot_a");
            let mut hkey = HKEY::default();
            assert_eq!(
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey_w.as_ptr()),
                    0,
                    KEY_SET_VALUE | KEY_READ,
                    &mut hkey
                ),
                ERROR_SUCCESS
            );
            let mut data_len = 0u32;
            let _ = RegQueryValueExW(
                hkey,
                PCWSTR(slot_w.as_ptr()),
                None,
                None,
                None,
                Some(&mut data_len),
            );
            let mut buf = vec![0u8; data_len as usize];
            let _ = RegQueryValueExW(
                hkey,
                PCWSTR(slot_w.as_ptr()),
                None,
                None,
                Some(buf.as_mut_ptr()),
                Some(&mut data_len),
            );
            if let Some(last) = buf.last_mut() {
                *last ^= 0xAA;
            }
            let _ = RegSetValueExW(hkey, PCWSTR(slot_w.as_ptr()), 0, REG_BINARY, Some(&buf));
            let _ = RegCloseKey(hkey);
        }
        assert!(
            load_volatile_session_key_with_entropy(&test_subkey, "slot_a", &*entropy).is_none(),
            "Tampered volatile ciphertext must be rejected"
        );

        // Clean isolated test volatile subkey
        clear_volatile_subkey(SWITCHENV_PARENT_REG_KEY, &test_leaf, &test_subkey);
        assert!(
            load_volatile_session_key_with_entropy(&test_subkey, "slot_a", &*entropy).is_none()
        );

        // 6. Exercise public save/load/clear API with live WTSSessionInfoEx timestamp entropy binding
        let pub_slot = format!("unit_test_slot_{}", Uuid::new_v4().simple());
        let pub_secret = [0xA3u8; 32];
        save_volatile_session_key(&pub_slot, &pub_secret).expect("public save");
        let pub_loaded = load_volatile_session_key(&pub_slot).expect("public load");
        assert_eq!(&*pub_loaded, &pub_secret);
        clear_volatile_session_keys();
        assert!(load_volatile_session_key(&pub_slot).is_none());
    }

    #[test]
    fn key_id_normalization_and_display_formatting() {
        assert_eq!(normalize_key_id("8f3a-c91e"), "8F3AC91E");
        assert_eq!(normalize_key_id("  8F3A C91E "), "8F3AC91E");
        assert_eq!(normalize_key_id("../8f3a-c91e\\"), "8F3AC91E");
        assert_eq!(format_key_id("8f3ac91e"), "8F3A-C91E");
        assert_eq!(format_key_id("8F3A-C91E"), "8F3A-C91E");
        assert_eq!(format_key_id("abcd"), "ABCD");
        assert_eq!(format_key_id(""), "");
    }

    #[test]
    fn usb_key_slot_file_codec_and_directory_io() {
        let secret = [0x7Cu8; 32];
        let encoded = encode_usb_key_slot(&secret);
        assert_eq!(encoded.len(), 40);
        assert_eq!(&encoded[..8], b"SWUSBK01");

        let decoded = decode_usb_key_slot(&encoded).expect("valid slot");
        assert_eq!(&*decoded, &secret);

        // Reject wrong magic and wrong length
        let mut bad_magic = encoded.to_vec();
        bad_magic[0] = b'X';
        assert!(decode_usb_key_slot(&bad_magic).is_err());
        assert!(decode_usb_key_slot(&encoded[..39]).is_err());

        // Exercise write_usb_key_slot & write/read/delete_usb_transfer_bundle on a temporary dir
        let temp_vol = std::env::temp_dir().join(format!("swenv_usb_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_vol).expect("create temp dir");
        let vol_str = format!("{}\\", temp_vol.display());

        write_usb_key_slot(&vol_str, "8f3a-c91e", &secret).expect("write key slot");
        let slot_file = temp_vol.join(".switchenv").join("8F3AC91E.key");
        assert!(slot_file.is_file());
        assert!(temp_vol.join(".switchenv").join("SWENVKEY.meta").is_file());
        let raw_on_disk = std::fs::read(&slot_file).expect("read key slot");
        assert_eq!(&*decode_usb_key_slot(&raw_on_disk).unwrap(), &secret);

        // Atomic in-place overwrite of existing `.key` slot without losing target
        let updated_secret = [0x3Eu8; 32];
        write_usb_key_slot(&vol_str, "8F3A-C91E", &updated_secret).expect("overwrite key slot");
        let raw_overwritten = std::fs::read(&slot_file).expect("read overwritten key slot");
        assert_eq!(
            &*decode_usb_key_slot(&raw_overwritten).unwrap(),
            &updated_secret
        );

        let bundle_bytes = b"SWENVXFR-mock-bundle-payload";
        let bundle_path = write_usb_transfer_bundle(&vol_str, "8F3A-C91E", bundle_bytes)
            .expect("write transfer bundle");
        assert!(bundle_path.is_file());

        let read_back =
            read_usb_transfer_bundle(&vol_str, "8f3ac91e").expect("read transfer bundle");
        assert_eq!(read_back, bundle_bytes);

        delete_usb_transfer_bundle(&vol_str, "8F3A-C91E").expect("delete transfer bundle");
        assert!(!bundle_path.exists());
        assert!(read_usb_transfer_bundle(&vol_str, "8F3AC91E").is_err());

        let _ = std::fs::remove_dir_all(&temp_vol);
    }

    #[test]
    fn safety_filter_and_provision_strategy_selection() {
        // System or non-USB or C: disks must always be rejected
        let c_disk = PsDiskRecord {
            disk_number: 0,
            friendly_name: "NVMe System SSD".to_string(),
            size: 512 * 1024 * MB,
            bus_type: "USB".to_string(),
            is_system: false,
            is_boot: false,
            is_read_only: false,
            partition_style: "GPT".to_string(),
            partitions: vec![PsPartitionRecord {
                partition_number: 1,
                offset: MB,
                size: 500 * 1024 * MB,
                drive_letter: "C".to_string(),
                access_paths: vec!["C:\\".to_string()],
                file_system: "NTFS".to_string(),
                label: "OS".to_string(),
                size_remaining: 100 * 1024 * MB,
                has_switchenv_dir: false,
            }],
        };
        assert!(!disk_passes_safety_filter(&c_disk, "C:"));

        // Undersized USB disk (< 64 MB, e.g. 32 MB) must be rejected to avoid GPT/partition underflow
        let tiny_usb = PsDiskRecord {
            disk_number: 1,
            friendly_name: "Tiny 32MB Token".to_string(),
            size: 32 * MB,
            bus_type: "USB".to_string(),
            is_system: false,
            is_boot: false,
            is_read_only: false,
            partition_style: "GPT".to_string(),
            partitions: vec![],
        };
        assert!(!disk_passes_safety_filter(&tiny_usb, "C:"));

        // Case 1: ReuseHiddenVolume
        let reuse_disk = PsDiskRecord {
            disk_number: 2,
            friendly_name: "Kingston USB".to_string(),
            size: 32 * 1024 * MB,
            bus_type: "USB".to_string(),
            is_system: false,
            is_boot: false,
            is_read_only: false,
            partition_style: "GPT".to_string(),
            partitions: vec![
                PsPartitionRecord {
                    partition_number: 1,
                    offset: MB,
                    size: 32 * 1000 * MB,
                    drive_letter: "E".to_string(),
                    access_paths: vec![
                        "E:\\".to_string(),
                        r"\\?\Volume{11111111-1111-1111-1111-111111111111}\".to_string(),
                    ],
                    file_system: "exFAT".to_string(),
                    label: "USB_DATA".to_string(),
                    size_remaining: 10 * 1024 * MB,
                    has_switchenv_dir: false,
                },
                PsPartitionRecord {
                    partition_number: 2,
                    offset: 32 * 1000 * MB + MB,
                    size: 16 * MB,
                    drive_letter: String::new(),
                    access_paths: vec![
                        r"\\?\Volume{22222222-2222-2222-2222-222222222222}\".to_string()
                    ],
                    file_system: "FAT32".to_string(),
                    label: "SWENVKEY".to_string(),
                    size_remaining: 15 * MB,
                    has_switchenv_dir: false,
                },
            ],
        };
        assert!(disk_passes_safety_filter(&reuse_disk, "C:"));
        let (_, strat1) = compute_provision_strategy(&reuse_disk);
        assert_eq!(
            strat1,
            UsbProvisionStrategy::ReuseHiddenVolume {
                volume_guid_path: r"\\?\Volume{22222222-2222-2222-2222-222222222222}\".to_string()
            }
        );

        // Case 2: ShrinkTail16Mb on NTFS with >= 64 MB free
        let ntfs_disk = PsDiskRecord {
            disk_number: 3,
            friendly_name: "SanDisk NTFS".to_string(),
            size: 16 * 1024 * MB,
            bus_type: "USB".to_string(),
            is_system: false,
            is_boot: false,
            is_read_only: false,
            partition_style: "MBR".to_string(),
            partitions: vec![PsPartitionRecord {
                partition_number: 1,
                offset: MB,
                size: 16 * 1024 * MB - 2 * MB,
                drive_letter: "F".to_string(),
                access_paths: vec!["F:\\".to_string()],
                file_system: "NTFS".to_string(),
                label: "WORK".to_string(),
                size_remaining: 512 * MB,
                has_switchenv_dir: false,
            }],
        };
        let (_, strat2) = compute_provision_strategy(&ntfs_disk);
        assert_eq!(
            strat2,
            UsbProvisionStrategy::ShrinkTail16Mb {
                partition_number: 1,
                drive_letter: Some("F:".to_string()),
            }
        );

        // Case 3: RepartitionDualGpt when exFAT/FAT32 fills the entire disk
        let exfat_disk = PsDiskRecord {
            disk_number: 4,
            friendly_name: "Samsung USB".to_string(),
            size: 64 * 1024 * MB,
            bus_type: "USB".to_string(),
            is_system: false,
            is_boot: false,
            is_read_only: false,
            partition_style: "MBR".to_string(),
            partitions: vec![PsPartitionRecord {
                partition_number: 1,
                offset: MB,
                size: 64 * 1024 * MB - 2 * MB,
                drive_letter: "G".to_string(),
                access_paths: vec!["G:\\".to_string()],
                file_system: "exFAT".to_string(),
                label: "DATA".to_string(),
                size_remaining: 20 * 1024 * MB,
                has_switchenv_dir: false,
            }],
        };
        let (_, strat3) = compute_provision_strategy(&exfat_disk);
        assert_eq!(
            strat3,
            UsbProvisionStrategy::RepartitionDualGpt {
                drive_letters: vec!["G:".to_string()],
            }
        );
    }

    #[test]
    fn list_usb_hidden_volumes_disks_and_device_epoch_do_not_panic() {
        let _epoch = crate::platform::windows::device_change_epoch();
        let _lock_epoch = crate::platform::windows::session_lock_epoch();
        let _volumes = list_usb_hidden_volumes();
        assert!(find_usb_key_secret("0000-0000-NONEXISTENT-9999").is_none());
        let disks = list_usb_disks().expect("list_usb_disks PowerShell query must succeed");
        let sys_drive = system_drive_prefix_upper();
        for d in &disks {
            assert!(
                !d.drive_letters
                    .iter()
                    .any(|dl| dl.eq_ignore_ascii_case(&sys_drive)),
                "System drive must never appear in USB candidates"
            );
        }
    }
}
