use crate::core::engine::{BroadcastResult, EngineError, EnvStore};
use crate::core::model::{normalize_key, BaselineValue, EnvScope, RegType, RegistryValue};
use crate::core::path::{DirInspectError, DriveKind, InspectedDir, PathInspector};
use crate::i18n::{is_en, tr};
use crate::platform::{TrayEvent, TrayStateSnapshot};
use crate::storage::CryptoProvider;
use cpui::Waker;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, ERROR_TIMEOUT,
    HANDLE, HLOCAL, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, WPARAM,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows::Win32::Security::{
    GetAce, GetTokenInformation, IsWellKnownSid, TokenElevation, TokenUser, ACCESS_ALLOWED_ACE,
    ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER, WELL_KNOWN_SID_TYPE, WinAuthenticatedUserSid, WinBuiltinUsersSid,
    WinInteractiveSid, WinWorldSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetFileAttributesW, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    VOLUME_NAME_DOS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
    REG_OPTION_NON_VOLATILE, REG_VALUE_TYPE,
};
use windows::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    CreateMutexW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    WaitForSingleObject, CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT, INFINITE,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, InvalidateRect, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS, HBITMAP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreateIconIndirect, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos,
    GetMessageW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SendMessageTimeoutW, SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage,
    CW_USEDEFAULT, HICON, HWND_BROADCAST, ICONINFO, IDI_APPLICATION, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, MSGFLT_ALLOW, SMTO_ABORTIFHUNG, SW_HIDE, SW_RESTORE, SW_SHOW,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU,
    WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP, WM_SETTINGCHANGE, WNDCLASSW,
    WS_OVERLAPPEDWINDOW,
};

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

// ============================================================================
// 1. DPAPI CryptoProvider
// ============================================================================

pub struct DpapiCrypto;

impl CryptoProvider for DpapiCrypto {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: plaintext.len() as u32,
                pbData: plaintext.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB::default();
            let desc = to_wide_nul("SwitchEnv");
            CryptProtectData(
                &input,
                PCWSTR(desc.as_ptr()),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(|e| format!("CryptProtectData 失败：{}", e))?;

            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let result = slice.to_vec();
            let _ = LocalFree(HLOCAL(output.pbData as *mut _));
            Ok(result)
        }
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: ciphertext.len() as u32,
                pbData: ciphertext.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB::default();
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(|e| format!("CryptUnprotectData 失败：{}", e))?;

            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let result = slice.to_vec();
            let _ = LocalFree(HLOCAL(output.pbData as *mut _));
            Ok(result)
        }
    }
}

// ============================================================================
// 2. WindowsEnvStore (Registry HKCU\Environment & HKLM\...\Environment)
// ============================================================================

/// Enumerate ONLY variable names (`lpData = None`) from `HKCU\Environment` or
/// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`.
/// Never reads or copies any environment variable values.
pub fn list_env_registry_key_names(scope: EnvScope) -> Vec<String> {
    let (root, subkey) = match scope {
        EnvScope::User => (HKEY_CURRENT_USER, "Environment"),
        EnvScope::System => (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
    };
    unsafe {
        let subkey_w = to_wide_nul(subkey);
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey);
        if status != ERROR_SUCCESS {
            return Vec::new();
        }
        let mut names = Vec::new();
        let mut index = 0u32;
        let mut name_buf = vec![0u16; 1024];
        loop {
            let mut name_len = name_buf.len() as u32;
            let st = RegEnumValueW(
                hkey,
                index,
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
            if st == ERROR_MORE_DATA {
                if name_buf.len() >= 65536 {
                    break;
                }
                name_buf.resize((name_buf.len() * 2).min(65536), 0);
                continue;
            }
            if st != ERROR_SUCCESS {
                break;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if !name.trim().is_empty() {
                names.push(name);
            }
            index += 1;
        }
        let _ = RegCloseKey(hkey);
        names
    }
}

pub struct WindowsEnvStore {
    user_subkey: String,
    system_subkey: String,
    broadcast_enabled: bool,
}

impl WindowsEnvStore {
    pub fn production() -> Self {
        Self {
            user_subkey: "Environment".to_string(),
            system_subkey: r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
                .to_string(),
            broadcast_enabled: true,
        }
    }

    /// Create an isolated store backed by a custom HKCU subkey (for integration tests).
    pub fn with_custom_user_subkey(subkey: impl Into<String>) -> Self {
        Self {
            user_subkey: subkey.into(),
            system_subkey: r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
                .to_string(),
            broadcast_enabled: false,
        }
    }

    fn read_value_from(
        &self,
        root: HKEY,
        subkey: &str,
        key: &str,
    ) -> Result<BaselineValue, EngineError> {
        unsafe {
            let subkey_w = to_wide_nul(subkey);
            let mut hkey = HKEY::default();
            let status = RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey);
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(BaselineValue::Missing);
            }
            if status != ERROR_SUCCESS {
                return Err(EngineError::RegistryRead {
                    key: subkey.to_string(),
                    message: format!("RegOpenKeyExW 返回 {:?}", status),
                });
            }

            let key_w = to_wide_nul(key);
            let mut val_type = REG_VALUE_TYPE::default();
            let mut data_len = 0u32;
            let probe = RegQueryValueExW(
                hkey,
                PCWSTR(key_w.as_ptr()),
                None,
                Some(&mut val_type),
                None,
                Some(&mut data_len),
            );
            if probe == ERROR_FILE_NOT_FOUND {
                let _ = RegCloseKey(hkey);
                return Ok(BaselineValue::Missing);
            }
            if probe != ERROR_SUCCESS && probe != ERROR_MORE_DATA {
                let _ = RegCloseKey(hkey);
                return Err(EngineError::RegistryRead {
                    key: format!("{}\\{}", subkey, key),
                    message: format!("RegQueryValueExW 返回 {:?}", probe),
                });
            }

            let mut data_buf = vec![0u8; data_len as usize];
            loop {
                let mut read_len = data_buf.len() as u32;
                let st = RegQueryValueExW(
                    hkey,
                    PCWSTR(key_w.as_ptr()),
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut read_len),
                );
                if st == ERROR_MORE_DATA {
                    data_buf.resize(read_len as usize + 64, 0);
                    continue;
                }
                if st == ERROR_FILE_NOT_FOUND {
                    let _ = RegCloseKey(hkey);
                    return Ok(BaselineValue::Missing);
                }
                if st != ERROR_SUCCESS {
                    let _ = RegCloseKey(hkey);
                    return Err(EngineError::RegistryRead {
                        key: format!("{}\\{}", subkey, key),
                        message: format!("RegQueryValueExW 返回 {:?}", st),
                    });
                }
                data_buf.truncate(read_len as usize);
                break;
            }

            // Preserve original key name casing stored in the registry without copying other values' data.
            let norm = normalize_key(key);
            let mut exact_name = key.to_string();
            let mut index = 0u32;
            let mut name_buf = vec![0u16; 1024];
            loop {
                let mut name_len = name_buf.len() as u32;
                let st = RegEnumValueW(
                    hkey,
                    index,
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
                if st == ERROR_MORE_DATA {
                    name_buf.resize(name_buf.len() * 2, 0);
                    continue;
                }
                if st != ERROR_SUCCESS {
                    break;
                }
                let candidate = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if normalize_key(&candidate) == norm {
                    exact_name = candidate;
                    break;
                }
                index += 1;
            }

            let _ = RegCloseKey(hkey);
            Ok(BaselineValue::Present(RegistryValue {
                name: exact_name,
                reg_type: RegType::from_raw(val_type.0),
                raw_bytes: data_buf,
            }))
        }
    }

    fn list_values_from(
        &self,
        root: HKEY,
        subkey: &str,
    ) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        unsafe {
            let subkey_w = to_wide_nul(subkey);
            let mut hkey = HKEY::default();
            let status = RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey);
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(BTreeMap::new());
            }
            if status != ERROR_SUCCESS {
                return Err(EngineError::RegistryRead {
                    key: subkey.to_string(),
                    message: format!("RegOpenKeyExW 返回 {:?}", status),
                });
            }

            let mut result = BTreeMap::new();
            let mut index = 0u32;
            let mut name_buf = vec![0u16; 16384];
            let mut data_buf = vec![0u8; 65536];

            loop {
                let mut name_len = name_buf.len() as u32;
                let mut data_len = data_buf.len() as u32;
                let mut val_type = 0u32;

                let st = RegEnumValueW(
                    hkey,
                    index,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                );
                if st == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if st != ERROR_SUCCESS {
                    // Resize buffer if needed
                    if data_len as usize > data_buf.len() {
                        data_buf.resize(data_len as usize + 256, 0);
                        continue;
                    }
                    let _ = RegCloseKey(hkey);
                    return Err(EngineError::RegistryRead {
                        key: subkey.to_string(),
                        message: format!("RegEnumValueW 返回 {:?}", st),
                    });
                }

                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let raw_bytes = data_buf[..data_len as usize].to_vec();
                result.insert(
                    name.clone(),
                    RegistryValue {
                        name,
                        reg_type: RegType::from_raw(val_type),
                        raw_bytes,
                    },
                );
                index += 1;
            }

            let _ = RegCloseKey(hkey);
            Ok(result)
        }
    }

    fn open_user_key_for_write(&self) -> Result<HKEY, EngineError> {
        unsafe {
            let subkey_w = to_wide_nul(&self.user_subkey);
            let mut hkey = HKEY::default();
            let status = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_w.as_ptr()),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_READ,
                None,
                &mut hkey,
                None,
            );
            if status != ERROR_SUCCESS {
                return Err(EngineError::RegistryWrite {
                    key: self.user_subkey.clone(),
                    message: format!("RegCreateKeyExW 返回 {:?}", status),
                });
            }
            Ok(hkey)
        }
    }

    fn open_system_key_for_write(&self) -> Result<HKEY, EngineError> {
        unsafe {
            let subkey_w = to_wide_nul(&self.system_subkey);
            let mut hkey = HKEY::default();
            let status = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_w.as_ptr()),
                0,
                KEY_SET_VALUE | KEY_READ,
                &mut hkey,
            );
            if status == ERROR_ACCESS_DENIED {
                return Err(EngineError::RegistryWrite {
                    key: self.system_subkey.clone(),
                    message: tr(
                        "需要管理员权限才能修改系统级环境变量，请点击「以管理员身份重启」",
                        "Administrator privileges are required to modify System environment variables. Click \"Restart as Admin\".",
                    )
                    .to_string(),
                });
            }
            if status != ERROR_SUCCESS {
                return Err(EngineError::RegistryWrite {
                    key: self.system_subkey.clone(),
                    message: format!("RegOpenKeyExW(HKLM) 返回 {:?}", status),
                });
            }
            Ok(hkey)
        }
    }
}

impl EnvStore for WindowsEnvStore {
    fn read_user_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
        self.read_value_from(HKEY_CURRENT_USER, &self.user_subkey, key)
    }

    fn read_system_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
        self.read_value_from(HKEY_LOCAL_MACHINE, &self.system_subkey, key)
    }

    fn list_user_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        self.list_values_from(HKEY_CURRENT_USER, &self.user_subkey)
    }

    fn list_system_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        self.list_values_from(HKEY_LOCAL_MACHINE, &self.system_subkey)
    }

    fn write_user_value(&self, val: &RegistryValue) -> Result<(), EngineError> {
        unsafe {
            let hkey = self.open_user_key_for_write()?;
            let name_w = to_wide_nul(&val.name);
            let status = RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_VALUE_TYPE(val.reg_type.to_raw()),
                Some(&val.raw_bytes),
            );
            let _ = RegCloseKey(hkey);
            if status != ERROR_SUCCESS {
                return Err(EngineError::RegistryWrite {
                    key: val.name.clone(),
                    message: format!("RegSetValueExW 返回 {:?}", status),
                });
            }
            Ok(())
        }
    }

    fn delete_user_value(&self, key: &str) -> Result<(), EngineError> {
        unsafe {
            let hkey = self.open_user_key_for_write()?;
            let name_w = to_wide_nul(key);
            let status = RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr()));
            let _ = RegCloseKey(hkey);
            if status == ERROR_FILE_NOT_FOUND || status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(EngineError::RegistryWrite {
                    key: key.to_string(),
                    message: format!("RegDeleteValueW 返回 {:?}", status),
                })
            }
        }
    }

    fn write_system_value(&self, val: &RegistryValue) -> Result<(), EngineError> {
        unsafe {
            let hkey = self.open_system_key_for_write()?;
            let name_w = to_wide_nul(&val.name);
            let status = RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_VALUE_TYPE(val.reg_type.to_raw()),
                Some(&val.raw_bytes),
            );
            let _ = RegCloseKey(hkey);
            if status == ERROR_ACCESS_DENIED {
                return Err(EngineError::RegistryWrite {
                    key: val.name.clone(),
                    message: tr(
                        "需要管理员权限才能修改系统级环境变量",
                        "Administrator privileges are required to modify System environment variables",
                    )
                    .to_string(),
                });
            }
            if status != ERROR_SUCCESS {
                return Err(EngineError::RegistryWrite {
                    key: val.name.clone(),
                    message: format!("RegSetValueExW(HKLM) 返回 {:?}", status),
                });
            }
            Ok(())
        }
    }

    fn delete_system_value(&self, key: &str) -> Result<(), EngineError> {
        unsafe {
            let hkey = self.open_system_key_for_write()?;
            let name_w = to_wide_nul(key);
            let status = RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr()));
            let _ = RegCloseKey(hkey);
            if status == ERROR_FILE_NOT_FOUND || status == ERROR_SUCCESS {
                Ok(())
            } else if status == ERROR_ACCESS_DENIED {
                Err(EngineError::RegistryWrite {
                    key: key.to_string(),
                    message: tr(
                        "需要管理员权限才能删除系统级环境变量",
                        "Administrator privileges are required to delete System environment variables",
                    )
                    .to_string(),
                })
            } else {
                Err(EngineError::RegistryWrite {
                    key: key.to_string(),
                    message: format!("RegDeleteValueW(HKLM) 返回 {:?}", status),
                })
            }
        }
    }

    fn broadcast_setting_change(&self) -> BroadcastResult {
        if !self.broadcast_enabled {
            return BroadcastResult::Sent;
        }
        unsafe {
            let env_w = to_wide_nul("Environment");
            let mut result = 0usize;
            let ret = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                WPARAM(0),
                LPARAM(env_w.as_ptr() as isize),
                SMTO_ABORTIFHUNG,
                3000,
                Some(&mut result),
            );
            if ret.0 != 0 {
                BroadcastResult::Sent
            } else {
                let err = GetLastError();
                if err == ERROR_TIMEOUT {
                    BroadcastResult::TimedOut
                } else {
                    BroadcastResult::Failed(format!("SendMessageTimeoutW 失败：{:?}", err))
                }
            }
        }
    }

    fn read_effective_env_block(&self) -> Result<BTreeMap<String, String>, EngineError> {
        read_fresh_user_env_block()
    }
}

/// Read fresh Windows user environment block via CreateEnvironmentBlock(bInherit=FALSE).
pub fn read_fresh_user_env_block() -> Result<BTreeMap<String, String>, EngineError> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| {
            EngineError::RegistryRead {
                key: "EnvBlock".to_string(),
                message: format!("OpenProcessToken 失败：{}", e),
            }
        })?;

        let mut env_block: *mut std::ffi::c_void = ptr::null_mut();
        let res = CreateEnvironmentBlock(&mut env_block, token, false);
        let _ = CloseHandle(token);
        res.map_err(|e| EngineError::RegistryRead {
            key: "EnvBlock".to_string(),
            message: format!("CreateEnvironmentBlock 失败：{}", e),
        })?;

        let mut map = BTreeMap::new();
        let mut cur = env_block as *const u16;
        while !cur.is_null() && *cur != 0 {
            let mut len = 0usize;
            while *cur.add(len) != 0 {
                len += 1;
            }
            let entry = String::from_utf16_lossy(std::slice::from_raw_parts(cur, len));
            // Skip hidden Windows drive-cwd entries starting with `=`
            if !entry.starts_with('=') {
                if let Some((k, v)) = entry.split_once('=') {
                    map.insert(k.to_string(), v.to_string());
                }
            }
            cur = cur.add(len + 1);
        }

        let _ = DestroyEnvironmentBlock(env_block);
        Ok(map)
    }
}

/// Launch a fresh Windows PowerShell (-NoProfile) with explicit CreateEnvironmentBlock(bInherit=FALSE).
pub fn launch_verification_powershell(active_profile_name: Option<&str>) -> Result<(), String> {
    unsafe {
        let mut sys_dir_buf = vec![0u16; 512];
        let sys_len = GetSystemDirectoryW(Some(&mut sys_dir_buf)) as usize;
        if sys_len == 0 || sys_len >= sys_dir_buf.len() {
            return Err("无法定位 Windows 系统目录".to_string());
        }
        let sys_dir = String::from_utf16_lossy(&sys_dir_buf[..sys_len]);
        let ps_exe = PathBuf::from(sys_dir)
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if !ps_exe.is_file() {
            return Err(format!("未找到 Windows PowerShell：{}", ps_exe.display()));
        }

        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("OpenProcessToken 失败：{}", e))?;

        let mut env_block: *mut std::ffi::c_void = ptr::null_mut();
        let env_res = CreateEnvironmentBlock(&mut env_block, token, false);
        let _ = CloseHandle(token);
        env_res.map_err(|e| format!("CreateEnvironmentBlock 失败：{}", e))?;

        let banner = match active_profile_name {
            Some(name) => {
                let escaped = name.replace('\'', "''");
                if is_en() {
                    format!(
                        "Write-Host '=== SwitchEnv Verification Terminal (Active: {}) ===' -ForegroundColor Cyan; Write-Host 'Launched with CreateEnvironmentBlock(bInherit=FALSE) reflecting the latest Windows user environment. Existing terminals/IDEs are unaffected.' -ForegroundColor DarkGray",
                        escaped
                    )
                } else {
                    format!(
                        "Write-Host '=== SwitchEnv 验证终端（已应用：{}）===' -ForegroundColor Cyan; Write-Host '此窗口使用 CreateEnvironmentBlock(bInherit=FALSE) 启动，反映最新 Windows 用户环境。已打开的其他终端/IDE 不受影响。' -ForegroundColor DarkGray",
                        escaped
                    )
                }
            }
            None => tr(
                "Write-Host '=== SwitchEnv 验证终端（当前未启用方案）===' -ForegroundColor Cyan; Write-Host '此窗口使用最新 Windows 用户环境启动。' -ForegroundColor DarkGray",
                "Write-Host '=== SwitchEnv Verification Terminal (No Active Profile) ===' -ForegroundColor Cyan; Write-Host 'Launched with the latest Windows user environment.' -ForegroundColor DarkGray",
            )
            .to_string(),
        };

        let app_w = to_wide_nul(&ps_exe.to_string_lossy());
        let mut cmd_w = to_wide_nul(&format!(
            "\"{}\" -NoProfile -NoExit -Command \"{}\"",
            ps_exe.display(),
            banner
        ));

        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();

        let create_res = CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            PWSTR(cmd_w.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE,
            Some(env_block as *const _),
            None,
            &si,
            &mut pi,
        );

        let _ = DestroyEnvironmentBlock(env_block);

        create_res.map_err(|e| format!("启动验证终端失败：{}", e))?;
        let _ = CloseHandle(pi.hProcess);
        let _ = CloseHandle(pi.hThread);
        Ok(())
    }
}

// ============================================================================
// 3. WindowsPathInspector (Handle-based canonicalization, reparse & ACL check)
// ============================================================================

pub struct WindowsPathInspector;

impl WindowsPathInspector {
    fn check_reparse_in_chain(path: &Path) -> Result<bool, DirInspectError> {
        let mut cur = Some(path);
        while let Some(p) = cur {
            let s = p.to_string_lossy();
            // Stop at drive root like `C:\`
            if s.len() <= 3 && s.ends_with('\\') {
                break;
            }
            let wide = to_wide_nul(&s);
            let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
            if attrs == u32::MAX {
                return Err(DirInspectError::NotFound);
            }
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Ok(true);
            }
            cur = p.parent();
        }
        Ok(false)
    }

    fn check_broad_write_dacl(path: &str, check_delete: bool) -> Result<bool, String> {
        unsafe {
            let wide = to_wide_nul(path);
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let status = GetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                &mut sd,
            );
            if status != ERROR_SUCCESS {
                return Err(format!("GetNamedSecurityInfoW 返回 {:?}", status));
            }
            // If DACL is null on NTFS, everyone has full access -> unsafe!
            if dacl.is_null() {
                if !sd.0.is_null() {
                    let _ = LocalFree(HLOCAL(sd.0));
                }
                return Ok(true);
            }

            let ace_count = (*dacl).AceCount as u32;
            let write_mask: u32 = FILE_GENERIC_WRITE.0
                | 0x0000_0002 // FILE_ADD_FILE
                | 0x0000_0004 // FILE_ADD_SUBDIRECTORY
                | 0x0004_0000 // WRITE_DAC
                | 0x0008_0000 // WRITE_OWNER
                | 0x1000_0000 // GENERIC_ALL
                | 0x4000_0000; // GENERIC_WRITE
            let delete_mask: u32 = 0x0001_0000 | 0x0000_0040; // DELETE | FILE_DELETE_CHILD
            let check_mask = if check_delete {
                write_mask | delete_mask
            } else {
                write_mask
            };

            let broad_sids: &[WELL_KNOWN_SID_TYPE] = &[
                WinWorldSid,
                WinAuthenticatedUserSid,
                WinBuiltinUsersSid,
                WinInteractiveSid,
            ];

            let mut risky = false;
            for i in 0..ace_count {
                let mut ace_ptr: *mut std::ffi::c_void = ptr::null_mut();
                if GetAce(dacl, i, &mut ace_ptr).is_err() || ace_ptr.is_null() {
                    continue;
                }
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                if ace.Header.AceType != 0 {
                    continue;
                }
                if (ace.Mask & check_mask) == 0 {
                    continue;
                }
                let sid = PSID(&ace.SidStart as *const u32 as *mut std::ffi::c_void);
                if broad_sids.iter().any(|&wk| IsWellKnownSid(sid, wk).as_bool()) {
                    risky = true;
                    break;
                }
            }

            if !sd.0.is_null() {
                let _ = LocalFree(HLOCAL(sd.0));
            }
            Ok(risky)
        }
    }
}

impl PathInspector for WindowsPathInspector {
    fn inspect_dir(&self, path: &str) -> Result<InspectedDir, DirInspectError> {
        let p = Path::new(path);
        let wide = to_wide_nul(path);
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs == u32::MAX {
            return Err(DirInspectError::NotFound);
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
            return Err(DirInspectError::NotADirectory);
        }

        let has_reparse = Self::check_reparse_in_chain(p)?;

        // Open handle to verify canonical path & file identity
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| DirInspectError::Unreadable(e.to_string()))?;

        if handle == INVALID_HANDLE_VALUE {
            return Err(DirInspectError::Unreadable("无法打开目录句柄".to_string()));
        }

        let mut final_buf = vec![0u16; 1024];
        let len = unsafe { GetFinalPathNameByHandleW(handle, &mut final_buf, VOLUME_NAME_DOS) };
        let mut file_info = BY_HANDLE_FILE_INFORMATION::default();
        let info_ok = unsafe { GetFileInformationByHandle(handle, &mut file_info).is_ok() };
        unsafe {
            let _ = CloseHandle(handle);
        }

        if len == 0 || len as usize >= final_buf.len() {
            return Err(DirInspectError::Unreadable(
                "GetFinalPathNameByHandleW 失败".to_string(),
            ));
        }
        let raw_final = String::from_utf16_lossy(&final_buf[..len as usize]);
        let canonical_path = raw_final
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw_final)
            .to_string();

        let identity = if info_ok {
            format!(
                "{:08x}:{:08x}{:08x}",
                file_info.dwVolumeSerialNumber, file_info.nFileIndexHigh, file_info.nFileIndexLow
            )
        } else {
            canonical_path.to_ascii_lowercase()
        };

        // Check drive type on root (e.g. `D:\`)
        let root_str = if canonical_path.len() >= 3 {
            format!("{}\\", &canonical_path[..2])
        } else {
            canonical_path.clone()
        };
        let root_w = to_wide_nul(&root_str);
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
        let drive_kind = match drive_type {
            3 => DriveKind::Fixed,
            2 => DriveKind::Removable,
            4 => DriveKind::Remote,
            _ => DriveKind::Other,
        };

        // Check DACL on target and ancestors
        let (writable_by_broad_users, permission_check_reliable) =
            match Self::check_broad_write_dacl(&canonical_path, false) {
                Ok(v) => (v, true),
                Err(_) => (true, false),
            };

        let mut ancestor_replaceable = false;
        let mut perm_ok = permission_check_reliable;
        let mut parent = Path::new(&canonical_path).parent();
        while let Some(anc) = parent {
            let anc_s = anc.to_string_lossy();
            if anc_s.len() <= 3 && anc_s.ends_with('\\') {
                break;
            }
            match Self::check_broad_write_dacl(&anc_s, true) {
                Ok(true) => {
                    ancestor_replaceable = true;
                    break;
                }
                Ok(false) => {}
                Err(_) => {
                    perm_ok = false;
                    break;
                }
            }
            parent = anc.parent();
        }

        Ok(InspectedDir {
            canonical_path,
            identity,
            drive_kind,
            has_reparse_point_in_chain: has_reparse,
            writable_by_broad_users,
            ancestor_replaceable_by_broad_users: ancestor_replaceable,
            permission_check_reliable: perm_ok,
        })
    }

    fn resolve_existing_identity(&self, entry: &str) -> Option<(String, String)> {
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.contains('%') {
            return None;
        }
        let wide = to_wide_nul(trimmed);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .ok()?;
        let mut final_buf = vec![0u16; 1024];
        let len = unsafe { GetFinalPathNameByHandleW(handle, &mut final_buf, VOLUME_NAME_DOS) };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let info_ok = unsafe { GetFileInformationByHandle(handle, &mut info).is_ok() };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if len == 0 || len as usize >= final_buf.len() {
            return None;
        }
        let raw_final = String::from_utf16_lossy(&final_buf[..len as usize]);
        let canonical = raw_final
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw_final)
            .to_string();
        let ident = if info_ok {
            format!(
                "{:08x}:{:08x}{:08x}",
                info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
            )
        } else {
            canonical.to_ascii_lowercase()
        };
        Some((canonical, ident))
    }

    fn find_command_in_dir(&self, dir: &str, cmd: &str) -> Option<String> {
        let pathext =
            std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
        let base = Path::new(dir);
        for ext in pathext.split(';').filter(|e| !e.trim().is_empty()) {
            let candidate = base.join(format!("{}{}", cmd, ext.trim()));
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().to_string());
            }
        }
        None
    }
}

// ============================================================================
// 4. Single-Instance Named Mutex per User SID + Window Show/Hide
// ============================================================================

pub struct SingleInstanceGuard {
    handle: HANDLE,
}

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

pub fn current_user_sid_string() -> Option<String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        if len == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            len,
            &mut len,
        )
        .is_err()
        {
            let _ = CloseHandle(token);
            return None;
        }
        let _ = CloseHandle(token);
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str = PWSTR::null();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str).is_err() || sid_str.is_null() {
            return None;
        }
        let s = sid_str.to_string().ok();
        let _ = LocalFree(HLOCAL(sid_str.0 as *mut _));
        s
    }
}

/// Acquire per-user named mutex. Returns `Ok(Some(guard))` if first instance,
/// or `Ok(None)` if another SwitchEnv instance is already running (and brings it to front).
pub fn acquire_single_instance() -> Result<Option<SingleInstanceGuard>, String> {
    let sid = current_user_sid_string().unwrap_or_else(|| "default".to_string());
    let mutex_name = format!("Local\\SwitchEnv_Instance_{}", sid);
    let wide = to_wide_nul(&mutex_name);
    unsafe {
        let handle = CreateMutexW(None, false, PCWSTR(wide.as_ptr()))
            .map_err(|e| format!("CreateMutexW 失败：{}", e))?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            restore_main_window("SwitchEnv");
            return Ok(None);
        }
        Ok(Some(SingleInstanceGuard { handle }))
    }
}

pub fn hide_main_window(title: &str) {
    unsafe {
        let title_w = to_wide_nul(title);
        if let Ok(hwnd) = FindWindowW(None, PCWSTR(title_w.as_ptr())) {
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }
}

pub fn restore_main_window(title: &str) {
    unsafe {
        let title_w = to_wide_nul(title);
        if let Ok(hwnd) = FindWindowW(None, PCWSTR(title_w.as_ptr())) {
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }
}

/// Check whether the current process is running with elevated Administrator privileges.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Relaunch the current SwitchEnv executable with UAC elevation (`runas`).
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("无法获取当前程序路径：{}", e))?;
    let exe_w = to_wide_nul(&exe.to_string_lossy());
    let verb_w = to_wide_nul("runas");
    unsafe {
        let res = ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            None,
            None,
            SW_SHOW,
        );
        if (res.0 as isize) <= 32 {
            return Err(tr(
                "未完成管理员提权（可能已取消 UAC 确认）",
                "Administrator elevation did not complete (UAC prompt may have been canceled)",
            )
            .to_string());
        }
    }
    Ok(())
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '\n' || c == '\x0b' || c == '"')
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Spawn the current SwitchEnv executable elevated (`runas`) with the given arguments,
/// synchronously wait for completion, and return its exit code.
pub fn run_self_elevated_and_wait(args: &[&str]) -> Result<i32, String> {
    let exe = std::env::current_exe().map_err(|e| {
        if is_en() {
            format!("Failed to locate current executable: {}", e)
        } else {
            format!("无法获取当前程序路径：{}", e)
        }
    })?;
    let exe_w = to_wide_nul(&exe.to_string_lossy());
    let verb_w = to_wide_nul("runas");
    let joined_params = args
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w = to_wide_nul(&joined_params);

    unsafe {
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: HWND::default(),
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(exe_w.as_ptr()),
            lpParameters: PCWSTR(params_w.as_ptr()),
            lpDirectory: PCWSTR::null(),
            nShow: SW_HIDE.0 as i32,
            ..Default::default()
        };

        if let Err(e) = ShellExecuteExW(&mut sei) {
            // HRESULT_FROM_WIN32(ERROR_CANCELLED = 1223) == 0x800704C7
            let canceled = (e.code().0 as u32) == 0x8007_04C7 || GetLastError().0 == 1223;
            if canceled {
                return Err(tr(
                    "已取消管理员权限确认（UAC），操作未执行",
                    "Administrator elevation (UAC) was canceled; operation aborted",
                )
                .to_string());
            }
            return Err(if is_en() {
                format!("Failed to launch elevated helper process: {}", e)
            } else {
                format!("启动管理员提权子进程失败：{}", e)
            });
        }

        if sei.hProcess.is_invalid() || sei.hProcess.0.is_null() {
            return Err(tr(
                "管理员提权子进程未能返回有效进程句柄",
                "Elevated helper process did not return a valid process handle",
            )
            .to_string());
        }

        WaitForSingleObject(sei.hProcess, INFINITE);

        let mut exit_code: u32 = 1;
        let code_res = GetExitCodeProcess(sei.hProcess, &mut exit_code);
        let _ = CloseHandle(sei.hProcess);

        code_res.map_err(|e| {
            if is_en() {
                format!("Failed to read elevated helper exit code: {}", e)
            } else {
                format!("读取提权子进程退出码失败：{}", e)
            }
        })?;

        Ok(exit_code as i32)
    }
}

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "SwitchEnv";

/// Enable or disable launching SwitchEnv when the current Windows user signs in.
pub fn set_launch_at_startup(enabled: bool) -> Result<(), String> {
    unsafe {
        let subkey_w = to_wide_nul(RUN_SUBKEY);
        let name_w = to_wide_nul(RUN_VALUE_NAME);
        let mut hkey = HKEY::default();
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_READ,
            None,
            &mut hkey,
            None,
        );
        if status != ERROR_SUCCESS {
            return Err(format!("打开开机启动注册表项失败：{:?}", status));
        }

        let res = if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("无法获取程序路径：{}", e))?;
            let cmd = format!("\"{}\"", exe.display());
            let bytes = crate::core::model::encode_utf16_nul(&cmd);
            let st = RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_VALUE_TYPE(1), // REG_SZ
                Some(&bytes),
            );
            if st == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!("写入开机启动项失败：{:?}", st))
            }
        } else {
            let st = RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr()));
            if st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!("移除开机启动项失败：{:?}", st))
            }
        };

        let _ = RegCloseKey(hkey);
        res
    }
}

#[derive(Debug, Clone)]
pub struct LatestReleaseInfo {
    pub tag_name: String,
    pub html_url: String,
    pub installer_url: Option<String>,
    pub portable_zip_url: Option<String>,
}

/// Open a URL in the user's default browser via ShellExecuteW.
pub fn open_url(url: &str) {
    unsafe {
        let verb = to_wide_nul("open");
        let target = to_wide_nul(url);
        let _ = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            None,
            None,
            SW_SHOW,
        );
    }
}

/// Fetch the latest GitHub release metadata using Windows built-in curl.exe (no console window).
pub fn fetch_latest_github_release(repo: &str) -> Result<LatestReleaseInfo, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let api_url = format!("https://api.github.com/repos/{}/releases/latest", repo);
    let output = std::process::Command::new("curl.exe")
        .args([
            "-sSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: SwitchEnv",
            &api_url,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("无法调用网络请求：{}", e))?;

    if !output.status.success() {
        return Err(tr(
            "检查更新失败，请检查网络连接",
            "Update check failed. Please check your network connection.",
        )
        .to_string());
    }

    let body = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&body).map_err(|_| {
        tr(
            "解析 GitHub 版本信息失败",
            "Failed to parse GitHub release metadata",
        )
        .to_string()
    })?;

    let Some(tag_name) = json.get("tag_name").and_then(|v| v.as_str()) else {
        if let Some(msg) = json.get("message").and_then(|v| v.as_str()) {
            if msg.contains("Not Found") {
                return Err(tr(
                    "仓库尚未发布稳定版本",
                    "No stable release published yet",
                )
                .to_string());
            }
            return Err(format!("GitHub API: {}", msg));
        }
        return Err(tr("未找到已发布的稳定版本", "No published release found").to_string());
    };

    let html_url = json
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("https://github.com/{}/releases", repo));

    let mut installer_url = None;
    let mut portable_zip_url = None;
    if let Some(assets) = json.get("assets").and_then(|v| v.as_array()) {
        for asset in assets {
            let name = asset
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let dl = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(url) = dl {
                if name.ends_with(".exe") && name.contains("setup") {
                    installer_url = Some(url);
                } else if name.ends_with(".zip") {
                    portable_zip_url = Some(url);
                } else if name.ends_with(".exe") && portable_zip_url.is_none() {
                    portable_zip_url = Some(url);
                }
            }
        }
    }

    Ok(LatestReleaseInfo {
        tag_name: tag_name.to_string(),
        html_url,
        installer_url,
        portable_zip_url,
    })
}

// ============================================================================
// 5. System Tray (Shell_NotifyIconW + hidden HWND + TaskbarCreated)
// ============================================================================

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_UPDATE: u32 = WM_APP + 2;
const WM_TRAY_QUIT: u32 = WM_APP + 3;
const WM_QUERYENDSESSION_MSG: u32 = 0x0011;
const WM_ENDSESSION_MSG: u32 = 0x0016;
const WM_POWERBROADCAST_MSG: u32 = 0x0218;
const PBT_APMSUSPEND_WPARAM: u32 = 0x0004;
const PBT_APMRESUMESUSPEND_WPARAM: u32 = 0x0007;
const PBT_APMRESUMEAUTOMATIC_WPARAM: u32 = 0x0012;
const WM_DEVICECHANGE_MSG: u32 = 0x0219;
const DBT_DEVNODES_CHANGED_WPARAM: u32 = 0x0007;
const DBT_DEVICEARRIVAL_WPARAM: u32 = 0x8000;
const DBT_DEVICEREMOVECOMPLETE_WPARAM: u32 = 0x8004;
const WM_WTSSESSION_CHANGE_MSG: u32 = 0x02B1;
const WTS_CONSOLE_CONNECT_CODE: u32 = 0x1;
const WTS_CONSOLE_DISCONNECT_CODE: u32 = 0x2;
const WTS_REMOTE_CONNECT_CODE: u32 = 0x3;
const WTS_REMOTE_DISCONNECT_CODE: u32 = 0x4;
const WTS_SESSION_LOGOFF_CODE: u32 = 0x6;
const WTS_SESSION_LOCK_CODE: u32 = 0x7;
const WTS_SESSION_UNLOCK_CODE: u32 = 0x8;
const TRAY_ICON_ID: u32 = 1;

static DEVICE_CHANGE_EPOCH: AtomicU64 = AtomicU64::new(0);
static SESSION_LOCK_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Monotonically increasing counter incremented whenever Windows broadcasts a USB / storage
/// hotplug notification (`WM_DEVICECHANGE`) to the tray window.
pub fn device_change_epoch() -> u64 {
    DEVICE_CHANGE_EPOCH.load(Ordering::SeqCst)
}

/// Monotonically increasing counter incremented whenever Windows notifies the tray window
/// of a session lock/logoff/disconnect (`WM_WTSSESSION_CHANGE`), system sleep/hibernate
/// (`WM_POWERBROADCAST`), or session end (`WM_QUERYENDSESSION` / `WM_ENDSESSION`).
pub fn session_lock_epoch() -> u64 {
    SESSION_LOCK_EPOCH.load(Ordering::SeqCst)
}

const MENU_CMD_OPEN: usize = 1001;
const MENU_CMD_STOP: usize = 1002;
const MENU_CMD_EXIT: usize = 1003;
const MENU_CMD_PROFILE_BASE: usize = 2000;

struct TrayShared {
    state: Mutex<TrayStateSnapshot>,
    tx: Sender<TrayEvent>,
    waker: Mutex<Option<Waker>>,
    session_lock_cb: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    taskbar_created_msg: Mutex<u32>,
}

static TRAY_SHARED: OnceLock<Arc<TrayShared>> = OnceLock::new();

pub struct WindowsTray {
    hwnd: Arc<Mutex<Option<isize>>>,
    shared: Arc<TrayShared>,
}

impl WindowsTray {
    pub fn start(tx: Sender<TrayEvent>) -> Result<Self, String> {
        let shared = TRAY_SHARED
            .get_or_init(|| {
                Arc::new(TrayShared {
                    state: Mutex::new(TrayStateSnapshot {
                        status_text: tr("SwitchEnv · 未启用", "SwitchEnv · Inactive").to_string(),
                        profiles: Vec::new(),
                        has_active: false,
                    }),
                    tx: tx.clone(),
                    waker: Mutex::new(None),
                    session_lock_cb: Mutex::new(None),
                    taskbar_created_msg: Mutex::new(0),
                })
            })
            .clone();

        let hwnd_slot: Arc<Mutex<Option<isize>>> = Arc::new(Mutex::new(None));
        let hwnd_clone = hwnd_slot.clone();
        let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(), String>>();

        std::thread::Builder::new()
            .name("switchenv-tray".to_string())
            .spawn(move || unsafe {
                let hinstance = GetModuleHandleW(None).unwrap_or_default();
                let class_name = to_wide_nul("SwitchEnvTrayHiddenWindow");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(tray_wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    ..Default::default()
                };
                RegisterClassW(&wc);

                let tb_msg = RegisterWindowMessageW(PCWSTR(to_wide_nul("TaskbarCreated").as_ptr()));
                if let Some(s) = TRAY_SHARED.get() {
                    *s.taskbar_created_msg.lock().unwrap() = tb_msg;
                }

                let title = to_wide_nul("SwitchEnvTrayHost");
                let hwnd = match CreateWindowExW(
                    Default::default(),
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    WS_OVERLAPPEDWINDOW,
                    CW_USEDEFAULT,
                    CW_USEDEFAULT,
                    0,
                    0,
                    None,
                    None,
                    hinstance,
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("创建托盘窗口失败：{}", e)));
                        return;
                    }
                };

                // Register WTS session change notifications (Win+L lock, user switch, RDP disconnect, logoff).
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);

                // Allow Explorer / system (medium integrity) to deliver tray, session, power & taskbar
                // messages even when SwitchEnv is running elevated as Administrator (UIPI).
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_TRAY_CALLBACK, MSGFLT_ALLOW, None);
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_DEVICECHANGE_MSG, MSGFLT_ALLOW, None);
                let _ =
                    ChangeWindowMessageFilterEx(hwnd, WM_WTSSESSION_CHANGE_MSG, MSGFLT_ALLOW, None);
                let _ =
                    ChangeWindowMessageFilterEx(hwnd, WM_POWERBROADCAST_MSG, MSGFLT_ALLOW, None);
                let _ =
                    ChangeWindowMessageFilterEx(hwnd, WM_QUERYENDSESSION_MSG, MSGFLT_ALLOW, None);
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_ENDSESSION_MSG, MSGFLT_ALLOW, None);
                if tb_msg != 0 {
                    let _ = ChangeWindowMessageFilterEx(hwnd, tb_msg, MSGFLT_ALLOW, None);
                }

                *hwnd_clone.lock().unwrap() = Some(hwnd.0 as isize);

                if !add_tray_icon(hwnd, "SwitchEnv") {
                    let _ = init_tx.send(Err("注册系统托盘图标失败".to_string()));
                } else {
                    let _ = init_tx.send(Ok(()));
                }

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                remove_tray_icon(hwnd);
                let _ = DestroyWindow(hwnd);
            })
            .map_err(|e| format!("启动托盘线程失败：{}", e))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                hwnd: hwnd_slot,
                shared,
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("托盘线程初始化异常退出".to_string()),
        }
    }

    pub fn set_waker(&self, waker: Waker) {
        *self.shared.waker.lock().unwrap() = Some(waker);
    }

    pub fn set_session_lock_handler<F>(&self, handler: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.shared.session_lock_cb.lock().unwrap() = Some(Box::new(handler));
    }

    pub fn update_state(&self, snapshot: TrayStateSnapshot) {
        *self.shared.state.lock().unwrap() = snapshot;
        if let Some(raw) = *self.hwnd.lock().unwrap() {
            unsafe {
                let _ = PostMessageW(HWND(raw as *mut _), WM_TRAY_UPDATE, WPARAM(0), LPARAM(0));
            }
        }
    }

    pub fn shutdown(&self) {
        if let Some(raw) = *self.hwnd.lock().unwrap() {
            unsafe {
                let _ = PostMessageW(HWND(raw as *mut _), WM_TRAY_QUIT, WPARAM(0), LPARAM(0));
            }
        }
    }
}

static TRAY_HICON: OnceLock<isize> = OnceLock::new();

unsafe fn create_brand_hicon() -> HICON {
    let raw = *TRAY_HICON.get_or_init(|| {
        let rgba = crate::ui::icon::brand_rgba_32();
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: 32,
                biHeight: -32, // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut std::ffi::c_void = ptr::null_mut();
        let color_bmp = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0)
            .unwrap_or_default();
        if !color_bmp.0.is_null() && !bits.is_null() {
            let dst = std::slice::from_raw_parts_mut(bits as *mut u8, 32 * 32 * 4);
            for i in 0..(32 * 32) {
                let r = rgba[i * 4];
                let g = rgba[i * 4 + 1];
                let b = rgba[i * 4 + 2];
                let a = rgba[i * 4 + 3];
                dst[i * 4] = b;
                dst[i * 4 + 1] = g;
                dst[i * 4 + 2] = r;
                dst[i * 4 + 3] = a;
            }
            let mask_bmp: HBITMAP = CreateBitmap(32, 32, 1, 1, None);
            let ii = ICONINFO {
                fIcon: true.into(),
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mask_bmp,
                hbmColor: color_bmp,
            };
            let hicon = CreateIconIndirect(&ii).unwrap_or_default();
            let _ = DeleteObject(color_bmp);
            if !mask_bmp.0.is_null() {
                let _ = DeleteObject(mask_bmp);
            }
            if !hicon.0.is_null() {
                return hicon.0 as isize;
            }
        }
        LoadIconW(None, IDI_APPLICATION)
            .map(|h| h.0 as isize)
            .unwrap_or(0)
    });
    HICON(raw as *mut _)
}

unsafe fn build_notify_data(hwnd: HWND, tip: &str) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        hIcon: create_brand_hicon(),
        ..Default::default()
    };
    let tip_w: Vec<u16> = OsStr::new(tip).encode_wide().take(127).collect();
    for (i, ch) in tip_w.into_iter().enumerate() {
        nid.szTip[i] = ch;
    }
    nid
}

unsafe fn add_tray_icon(hwnd: HWND, tip: &str) -> bool {
    let nid = build_notify_data(hwnd, tip);
    Shell_NotifyIconW(NIM_ADD, &nid).as_bool()
}

unsafe fn modify_tray_icon(hwnd: HWND, tip: &str) {
    let nid = build_notify_data(hwnd, tip);
    let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
}

unsafe fn remove_tray_icon(hwnd: HWND) {
    let nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_ID,
        ..Default::default()
    };
    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
}

unsafe fn show_tray_menu(hwnd: HWND) {
    let Some(shared) = TRAY_SHARED.get() else {
        return;
    };
    let snapshot = shared.state.lock().unwrap().clone();
    let Ok(hmenu) = CreatePopupMenu() else {
        return;
    };

    let header_w = to_wide_nul(&snapshot.status_text);
    let _ = AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, PCWSTR(header_w.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, None);

    for (idx, p) in snapshot.profiles.iter().enumerate() {
        let label = if p.is_active {
            if is_en() {
                format!("{} (Active)", p.name)
            } else {
                format!("{}（已应用）", p.name)
            }
        } else {
            p.name.clone()
        };
        let label_w = to_wide_nul(&label);
        let flags = if p.is_active {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let _ = AppendMenuW(
            hmenu,
            flags,
            MENU_CMD_PROFILE_BASE + idx,
            PCWSTR(label_w.as_ptr()),
        );
    }

    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, None);
    let stop_w = to_wide_nul(tr("停用当前方案", "Deactivate Current Profile"));
    let stop_flags = if snapshot.has_active {
        MF_STRING
    } else {
        MF_STRING | MF_GRAYED
    };
    let _ = AppendMenuW(hmenu, stop_flags, MENU_CMD_STOP, PCWSTR(stop_w.as_ptr()));

    let open_w = to_wide_nul(tr("打开主窗口", "Open SwitchEnv"));
    let _ = AppendMenuW(hmenu, MF_STRING, MENU_CMD_OPEN, PCWSTR(open_w.as_ptr()));

    let exit_w = to_wide_nul(tr("退出 SwitchEnv", "Exit SwitchEnv"));
    let _ = AppendMenuW(hmenu, MF_STRING, MENU_CMD_EXIT, PCWSTR(exit_w.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    )
    .0 as usize;
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(hmenu);

    let event = if cmd == MENU_CMD_OPEN {
        Some(TrayEvent::OpenWindow)
    } else if cmd == MENU_CMD_STOP {
        Some(TrayEvent::Deactivate)
    } else if cmd == MENU_CMD_EXIT {
        Some(TrayEvent::ExitApp)
    } else if cmd >= MENU_CMD_PROFILE_BASE {
        let idx = cmd - MENU_CMD_PROFILE_BASE;
        snapshot
            .profiles
            .get(idx)
            .map(|p| TrayEvent::SwitchProfile(p.id.clone()))
    } else {
        None
    };

    if let Some(ev) = event {
        let is_exit = matches!(ev, TrayEvent::ExitApp);
        let is_open = matches!(ev, TrayEvent::OpenWindow);
        if is_open {
            // Restore directly from tray thread so hidden window becomes visible before Wake
            restore_main_window(crate::ui::MAIN_WINDOW_TITLE);
        }
        let _ = shared.tx.send(ev);
        if let Some(ref waker) = *shared.waker.lock().unwrap() {
            waker.wake();
        }
        if is_exit {
            crate::platform::usb::clear_volatile_session_keys();
            remove_tray_icon(hwnd);
            let _ = WTSUnRegisterSessionNotification(hwnd);
            PostQuitMessage(0);
            // If main window is hidden (SW_HIDE), Windows does not dispatch WM_PAINT/Wake;
            // ensure the process exits cleanly after giving the UI loop a brief window.
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(150));
                std::process::exit(0);
            });
        }
    }
}

unsafe fn invalidate_main_window(title: &str) {
    let title_w = to_wide_nul(title);
    if let Ok(main_hwnd) = FindWindowW(None, PCWSTR(title_w.as_ptr())) {
        if !main_hwnd.0.is_null() {
            let _ = InvalidateRect(main_hwnd, None, false);
        }
    }
}

unsafe fn handle_session_lock_or_leave() {
    crate::platform::usb::clear_volatile_session_keys();
    SESSION_LOCK_EPOCH.fetch_add(1, Ordering::SeqCst);
    if let Some(shared) = TRAY_SHARED.get() {
        if let Some(ref cb) = *shared.session_lock_cb.lock().unwrap() {
            cb();
        }
        if let Some(ref waker) = *shared.waker.lock().unwrap() {
            waker.wake();
        }
    }
    invalidate_main_window(crate::ui::MAIN_WINDOW_TITLE);
}

unsafe fn handle_session_resume_or_unlock() {
    if let Some(shared) = TRAY_SHARED.get() {
        if let Some(ref waker) = *shared.waker.lock().unwrap() {
            waker.wake();
        }
    }
    invalidate_main_window(crate::ui::MAIN_WINDOW_TITLE);
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(shared) = TRAY_SHARED.get() {
        let tb_msg = *shared.taskbar_created_msg.lock().unwrap();
        if tb_msg != 0 && msg == tb_msg {
            let tip = shared.state.lock().unwrap().status_text.clone();
            add_tray_icon(hwnd, &tip);
            return LRESULT(0);
        }
    }

    match msg {
        WM_TRAY_CALLBACK => {
            let ev = (lparam.0 & 0xFFFF) as u32;
            if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                show_tray_menu(hwnd);
            } else if ev == WM_LBUTTONDBLCLK {
                restore_main_window(crate::ui::MAIN_WINDOW_TITLE);
                if let Some(shared) = TRAY_SHARED.get() {
                    let _ = shared.tx.send(TrayEvent::OpenWindow);
                    if let Some(ref waker) = *shared.waker.lock().unwrap() {
                        waker.wake();
                    }
                }
            }
            LRESULT(0)
        }
        WM_TRAY_UPDATE => {
            if let Some(shared) = TRAY_SHARED.get() {
                let tip = shared.state.lock().unwrap().status_text.clone();
                modify_tray_icon(hwnd, &tip);
            }
            LRESULT(0)
        }
        WM_TRAY_QUIT => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_WTSSESSION_CHANGE_MSG => {
            let code = wparam.0 as u32;
            match code {
                WTS_SESSION_LOCK_CODE
                | WTS_SESSION_LOGOFF_CODE
                | WTS_CONSOLE_DISCONNECT_CODE
                | WTS_REMOTE_DISCONNECT_CODE => {
                    handle_session_lock_or_leave();
                }
                WTS_SESSION_UNLOCK_CODE
                | WTS_CONSOLE_CONNECT_CODE
                | WTS_REMOTE_CONNECT_CODE => {
                    handle_session_resume_or_unlock();
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_POWERBROADCAST_MSG => {
            let pbt = wparam.0 as u32;
            match pbt {
                PBT_APMSUSPEND_WPARAM => {
                    handle_session_lock_or_leave();
                }
                PBT_APMRESUMEAUTOMATIC_WPARAM | PBT_APMRESUMESUSPEND_WPARAM => {
                    handle_session_resume_or_unlock();
                }
                _ => {}
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_QUERYENDSESSION_MSG | WM_ENDSESSION_MSG => {
            crate::platform::usb::clear_volatile_session_keys();
            SESSION_LOCK_EPOCH.fetch_add(1, Ordering::SeqCst);
            if let Some(shared) = TRAY_SHARED.get() {
                if let Some(ref cb) = *shared.session_lock_cb.lock().unwrap() {
                    cb();
                }
                if let Some(ref waker) = *shared.waker.lock().unwrap() {
                    waker.wake();
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DEVICECHANGE_MSG => {
            let ev = wparam.0 as u32;
            if matches!(
                ev,
                DBT_DEVICEARRIVAL_WPARAM
                    | DBT_DEVICEREMOVECOMPLETE_WPARAM
                    | DBT_DEVNODES_CHANGED_WPARAM
            ) {
                DEVICE_CHANGE_EPOCH.fetch_add(1, Ordering::SeqCst);
                if let Some(shared) = TRAY_SHARED.get() {
                    if let Some(ref waker) = *shared.waker.lock().unwrap() {
                        waker.wake();
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DESTROY => {
            let _ = WTSUnRegisterSessionNotification(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
