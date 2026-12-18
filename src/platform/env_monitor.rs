use crate::core::model::{
    EnvAccessCaptureChannel, EnvAccessKind, EnvAccessLogEntry, EnvAccessOrigin,
    EnvAuditEngineStatus, EnvScope, EnvWatchFilter,
};
use crate::i18n::{is_en, tr};
use crate::platform::audit::bump_env_audit_epoch;
use crate::platform::windows::{
    current_user_sid_string, is_process_elevated, list_env_registry_key_names,
    run_self_elevated_and_wait,
};
use crate::storage::Storage;
use chrono::{DateTime, TimeZone, Utc};
use cpui::Waker;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use uuid::Uuid;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, BOOL, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, HLOCAL,
    LUID,
};
use windows::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy, AUDIT_POLICY_INFORMATION,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_REGISTRY_KEY,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorSacl, LookupPrivilegeValueW, ACL,
    LUID_AND_ATTRIBUTES, PSECURITY_DESCRIPTOR, PSID, SACL_SECURITY_INFORMATION,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_64_BIT_HEADER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

const ETW_SESSION_NAME: &str = "SwitchEnv_KernelRegistryAudit";

/// `Microsoft-Windows-Kernel-Registry`
const GUID_KERNEL_REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
/// `Microsoft-Windows-Kernel-Process`
const GUID_KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// `Audit Registry` Subcategory GUID (`{0CCE921E-69AE-11D9-BED3-505054503030}`)
const GUID_AUDIT_SUBCATEGORY_REGISTRY: GUID =
    GUID::from_u128(0x0cce921e_69ae_11d9_bed3_505054503030);

/// Kernel-Registry keywords: CreateKey(0x1000) | OpenKey(0x2000) | QueryValueKey(0x0400)
/// | EnumerateValueKey(0x0010) | CloseKey(0x0001)
const KERNEL_REGISTRY_KEYWORDS: u64 = 0x3411;
/// Kernel-Process keyword: WINEVENT_KEYWORD_PROCESS(0x10)
const KERNEL_PROCESS_KEYWORDS: u64 = 0x10;

/// Audit policy bit flags (`ntsecapi.h`)
const POLICY_AUDIT_EVENT_SUCCESS: u32 = 0x0000_0001;
const POLICY_AUDIT_EVENT_FAILURE: u32 = 0x0000_0002;
const POLICY_AUDIT_EVENT_NONE: u32 = 0x0000_0004;

/// SDDL audit ACE injected for `KEY_QUERY_VALUE` (`0x1`) by Everyone (`WD`) on successful access (`SA`).
const SWITCHENV_AUDIT_ACE: &str = "(AU;SA;0x1;;;WD)";

const NT_STATUS_NO_MORE_ENTRIES: u32 = 0x8000_001A;
const FILETIME_UNIX_EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn filetime_i64_to_utc(ft: i64) -> DateTime<Utc> {
    if ft <= FILETIME_UNIX_EPOCH_DIFF_100NS {
        return Utc::now();
    }
    let unix_100ns = ft - FILETIME_UNIX_EPOCH_DIFF_100NS;
    let secs = unix_100ns / 10_000_000;
    let nanos = ((unix_100ns % 10_000_000) * 100) as u32;
    Utc.timestamp_opt(secs, nanos)
        .single()
        .unwrap_or_else(Utc::now)
}

// ============================================================================
// 1. Registry Kernel Path Classification & Binary / XML Parsers
// ============================================================================

/// Classify whether a Windows kernel registry path refers strictly to the System
/// (`HKLM\SYSTEM\...\Control\Session Manager\Environment`) or User (`HKU\<SID>\Environment`) key.
pub fn classify_env_registry_path(
    raw_path: &str,
    preferred_user_sid: Option<&str>,
) -> Option<EnvScope> {
    let trimmed = raw_path.trim().trim_end_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1. System scope:
    //    \registry\machine\system\currentcontrolset\control\session manager\environment
    //    \registry\machine\system\controlset001\control\session manager\environment
    if let Some(rest) = lower.strip_prefix(r"\registry\machine\system\") {
        if rest == r"currentcontrolset\control\session manager\environment" {
            return Some(EnvScope::System);
        }
        if let Some(after_cs) = rest.strip_prefix("controlset") {
            if after_cs.len() > 3
                && after_cs.as_bytes()[..3].iter().all(|b| b.is_ascii_digit())
                && &after_cs[3..] == r"\control\session manager\environment"
            {
                return Some(EnvScope::System);
            }
        }
        return None;
    }

    // 2. User scope:
    //    \registry\user\<sid>\environment  (excluding `<sid>_classes`)
    if let Some(rest) = lower.strip_prefix(r"\registry\user\") {
        let (sid_part, sub) = rest.split_once('\\')?;
        if sub != "environment" || sid_part.ends_with("_classes") {
            return None;
        }
        if let Some(pref) = preferred_user_sid {
            if sid_part.eq_ignore_ascii_case(pref) {
                return Some(EnvScope::User);
            }
        }
        if sid_part.starts_with("s-1-5-21-") {
            return Some(EnvScope::User);
        }
    }

    None
}

fn is_potential_parent_env_base(raw_path: &str) -> bool {
    let lower = raw_path.trim().trim_end_matches('\\').to_ascii_lowercase();
    if lower.starts_with(r"\registry\user\s-1-5-21-") && !lower.contains("_classes") {
        let depth = lower.matches('\\').count();
        return depth <= 3;
    }
    if lower.starts_with(r"\registry\machine\system\")
        && (lower.ends_with(r"\session manager") || lower.ends_with(r"\control"))
    {
        return true;
    }
    false
}

fn read_u32_le(buf: &[u8], off: &mut usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(*off..end)?.try_into().ok()?;
    *off = end;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: &mut usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(*off..end)?.try_into().ok()?;
    *off = end;
    Some(u64::from_le_bytes(bytes))
}

fn read_ptr_le(buf: &[u8], off: &mut usize, is_64bit: bool) -> Option<u64> {
    if is_64bit {
        read_u64_le(buf, off)
    } else {
        read_u32_le(buf, off).map(|v| v as u64)
    }
}

fn read_utf16_z(buf: &[u8], off: &mut usize) -> Option<String> {
    if *off >= buf.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut pos = *off;
    while pos + 2 <= buf.len() {
        let u = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        if u == 0 {
            *off = pos;
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(u);
    }
    *off = buf.len();
    Some(String::from_utf16_lossy(&units))
}

// ============================================================================
// 2. Process Info Resolver & NT Device Path -> DOS Drive Mapper
// ============================================================================

struct DevicePathMapper {
    prefixes: Vec<(String, String)>,
}

impl DevicePathMapper {
    fn new() -> Self {
        let mut prefixes = Vec::new();
        let mut target_buf = vec![0u16; 512];
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let drive_w = to_wide_nul(&drive);
            unsafe {
                let len = QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut target_buf)) as usize;
                if len > 0 {
                    let nul = target_buf[..len]
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(len);
                    let dev = String::from_utf16_lossy(&target_buf[..nul]);
                    if !dev.is_empty() {
                        prefixes.push((dev, drive));
                    }
                }
            }
        }
        // Sort longest device prefix first to avoid `\Device\HarddiskVolume1` matching `\Device\HarddiskVolume10`.
        prefixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Self { prefixes }
    }

    fn normalize_path(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        for (dev, drive) in &self.prefixes {
            if trimmed.len() >= dev.len()
                && trimmed[..dev.len()].eq_ignore_ascii_case(dev)
                && (trimmed.len() == dev.len() || trimmed.as_bytes()[dev.len()] == b'\\')
            {
                return format!("{}{}", drive, &trimmed[dev.len()..]);
            }
        }
        trimmed.to_string()
    }
}

#[derive(Debug, Clone)]
struct CachedProcessInfo {
    name: String,
    path: String,
    parent_pid: Option<u32>,
    updated_at: Instant,
}

struct ProcessCache {
    entries: HashMap<u32, CachedProcessInfo>,
    mapper: DevicePathMapper,
}

impl ProcessCache {
    fn new() -> Self {
        let mut cache = Self {
            entries: HashMap::with_capacity(256),
            mapper: DevicePathMapper::new(),
        };
        cache.seed_from_toolhelp();
        cache
    }

    fn seed_from_toolhelp(&mut self) {
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return;
            };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let now = Instant::now();
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let pid = entry.th32ProcessID;
                    let ppid = (entry.th32ParentProcessID != 0).then_some(entry.th32ParentProcessID);
                    let nul = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let short_name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                    let full_path = query_win32_process_image(pid)
                        .unwrap_or_else(|| short_name.clone());
                    self.entries.insert(
                        pid,
                        CachedProcessInfo {
                            name: short_name,
                            path: full_path,
                            parent_pid: ppid,
                            updated_at: now,
                        },
                    );
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
    }

    fn record_process_start(&mut self, pid: u32, ppid: u32, raw_image: &str) {
        if self.entries.len() > 4096 {
            let cutoff = Instant::now() - Duration::from_secs(300);
            self.entries.retain(|_, v| v.updated_at >= cutoff);
        }
        let path = query_win32_process_image(pid)
            .unwrap_or_else(|| self.mapper.normalize_path(raw_image));
        let name = Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("PID-{}", pid));
        self.entries.insert(
            pid,
            CachedProcessInfo {
                name,
                path,
                parent_pid: (ppid != 0).then_some(ppid),
                updated_at: Instant::now(),
            },
        );
    }

    fn resolve(&mut self, pid: u32) -> (String, String, Option<u32>, Option<String>) {
        if pid == 0 {
            return ("System Idle".to_string(), "System".to_string(), None, None);
        }
        if pid == 4 {
            return ("System".to_string(), "NT Kernel & System".to_string(), None, None);
        }

        let info = if let Some(existing) = self.entries.get(&pid).cloned() {
            existing
        } else {
            let path = query_win32_process_image(pid).unwrap_or_else(|| format!("PID {}", pid));
            let name = Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("PID {}", pid));
            let created = CachedProcessInfo {
                name,
                path,
                parent_pid: None,
                updated_at: Instant::now(),
            };
            self.entries.insert(pid, created.clone());
            created
        };

        let parent_name = info
            .parent_pid
            .and_then(|ppid| self.entries.get(&ppid).map(|p| p.name.clone()));
        (info.name, info.path, info.parent_pid, parent_name)
    }
}

fn query_win32_process_image(pid: u32) -> Option<String> {
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            hproc,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(hproc);
        if ok && size > 0 {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }
}

// ============================================================================
// 3. Privilege & Registry SACL + Audit Policy Configuration / Restoration
// ============================================================================

fn bi_err(zh: impl Into<String>, en: impl Into<String>) -> String {
    if is_en() {
        en.into()
    } else {
        zh.into()
    }
}

pub fn enable_security_privilege() -> Result<(), String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| {
            bi_err(
                format!("打开进程令牌失败：{}", e),
                format!("OpenProcessToken(SE_SECURITY) failed: {}", e),
            )
        })?;

        let priv_name = to_wide_nul("SeSecurityPrivilege");
        let mut luid = LUID::default();
        if let Err(e) = LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_name.as_ptr()), &mut luid)
        {
            let _ = CloseHandle(token);
            return Err(bi_err(
                format!("查询 SeSecurityPrivilege 失败：{}", e),
                format!("LookupPrivilegeValueW(SeSecurityPrivilege) failed: {}", e),
            ));
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let adjust_res = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
        let last_err = GetLastError();
        let _ = CloseHandle(token);

        adjust_res.map_err(|e| {
            bi_err(
                format!("启用安全审计特权失败：{}", e),
                format!("AdjustTokenPrivileges failed: {}", e),
            )
        })?;
        if last_err != ERROR_SUCCESS {
            return Err(bi_err(
                format!("当前令牌缺少 SeSecurityPrivilege 特权（错误码 {:?}）", last_err),
                format!("Current token lacks SeSecurityPrivilege ({:?})", last_err),
            ));
        }
        Ok(())
    }
}

fn read_registry_key_sacl_sddl(reg_obj_name: &str) -> Result<String, String> {
    unsafe {
        let obj_w = to_wide_nul(reg_obj_name);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = GetNamedSecurityInfoW(
            PCWSTR(obj_w.as_ptr()),
            SE_REGISTRY_KEY,
            SACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        );
        if err != ERROR_SUCCESS {
            return Err(format!(
                "读取注册表 SACL 失败 ({}): {:?}",
                reg_obj_name, err
            ));
        }

        let mut str_ptr = PWSTR::null();
        let conv = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            SACL_SECURITY_INFORMATION,
            &mut str_ptr,
            None,
        );
        let _ = LocalFree(HLOCAL(sd.0));
        conv.map_err(|e| format!("转换 SACL 到 SDDL 失败：{}", e))?;

        let sddl = if str_ptr.is_null() {
            String::new()
        } else {
            let s = str_ptr.to_string().unwrap_or_default();
            let _ = LocalFree(HLOCAL(str_ptr.0 as *mut _));
            s
        };
        Ok(sddl)
    }
}

fn write_registry_key_sacl_sddl(reg_obj_name: &str, sddl: &str) -> Result<(), String> {
    unsafe {
        let effective_sddl = if sddl.trim().is_empty() {
            "S:"
        } else {
            sddl.trim()
        };
        let sddl_w = to_wide_nul(effective_sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("解析 SACL SDDL ({}) 失败：{}", effective_sddl, e))?;

        let mut sacl_present = BOOL::default();
        let mut sacl_defaulted = BOOL::default();
        let mut psacl: *mut ACL = ptr::null_mut();
        if let Err(e) =
            GetSecurityDescriptorSacl(sd, &mut sacl_present, &mut psacl, &mut sacl_defaulted)
        {
            let _ = LocalFree(HLOCAL(sd.0));
            return Err(format!("提取 SACL 指针失败：{}", e));
        }

        let obj_w = to_wide_nul(reg_obj_name);
        let err = SetNamedSecurityInfoW(
            PCWSTR(obj_w.as_ptr()),
            SE_REGISTRY_KEY,
            SACL_SECURITY_INFORMATION,
            PSID::default(),
            PSID::default(),
            None,
            Some(psacl as *const ACL),
        );
        let _ = LocalFree(HLOCAL(sd.0));
        if err != ERROR_SUCCESS {
            return Err(format!(
                "写入注册表 SACL 失败 ({}): {:?}",
                reg_obj_name, err
            ));
        }
        Ok(())
    }
}

fn inject_audit_ace_into_sddl(orig_sddl: &str) -> String {
    let trimmed = orig_sddl.trim();
    if trimmed.to_ascii_uppercase().contains(&SWITCHENV_AUDIT_ACE.to_ascii_uppercase()) {
        return trimmed.to_string();
    }
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("S:") {
        return format!("S:{}", SWITCHENV_AUDIT_ACE);
    }
    if let Some(rest) = trimmed.strip_prefix("S:").or_else(|| trimmed.strip_prefix("s:")) {
        // Keep optional SACL control flags like `AI`, `AR`, `P` before first `(`
        if let Some(paren_idx) = rest.find('(') {
            let flags = &rest[..paren_idx];
            let aces = &rest[paren_idx..];
            return format!("S:{}{}{}", flags, SWITCHENV_AUDIT_ACE, aces);
        }
        return format!("S:{}{}", rest, SWITCHENV_AUDIT_ACE);
    }
    format!("S:{}", SWITCHENV_AUDIT_ACE)
}

fn remove_injected_ace_from_sddl(current_sddl: &str) -> String {
    let replaced = current_sddl.replace(SWITCHENV_AUDIT_ACE, "");
    let replaced_ci = replaced.replace("(au;sa;0x1;;;wd)", "");
    if replaced_ci.trim().is_empty() {
        "S:".to_string()
    } else {
        replaced_ci
    }
}

fn query_audit_registry_policy_flags() -> Result<u32, String> {
    unsafe {
        let guids = [GUID_AUDIT_SUBCATEGORY_REGISTRY];
        let mut info_ptr: *mut AUDIT_POLICY_INFORMATION = ptr::null_mut();
        if !AuditQuerySystemPolicy(&guids, &mut info_ptr).as_bool() || info_ptr.is_null() {
            return Err(format!(
                "AuditQuerySystemPolicy 失败：{:?}",
                GetLastError()
            ));
        }
        let flags = (*info_ptr).AuditingInformation;
        AuditFree(info_ptr as *const c_void);
        Ok(flags)
    }
}

fn set_audit_registry_policy_flags(flags: u32) -> Result<(), String> {
    unsafe {
        let policy = [AUDIT_POLICY_INFORMATION {
            AuditSubCategoryGuid: GUID_AUDIT_SUBCATEGORY_REGISTRY,
            AuditingInformation: flags,
            AuditCategoryGuid: GUID::zeroed(),
        }];
        if !AuditSetSystemPolicy(&policy).as_bool() {
            return Err(format!("AuditSetSystemPolicy 失败：{:?}", GetLastError()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaclConfigSnapshot {
    pub prev_audit_registry_flags: u32,
    pub prev_user_sacl_sddl: String,
    pub prev_system_sacl_sddl: String,
}

fn user_env_named_object(user_sid: &str) -> String {
    format!(r"USERS\{}\Environment", user_sid)
}

const SYSTEM_ENV_NAMED_OBJECT: &str =
    r"MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Configure `KEY_QUERY_VALUE` SACL on User & System `Environment` keys and enable `Audit Registry` success policy.
pub fn apply_sacl_offline_auditing(
    user_sid: &str,
    existing_snapshot: Option<SaclConfigSnapshot>,
) -> Result<SaclConfigSnapshot, String> {
    enable_security_privilege()?;

    let user_obj = user_env_named_object(user_sid);
    let cur_user_sacl = read_registry_key_sacl_sddl(&user_obj)?;
    let cur_sys_sacl = read_registry_key_sacl_sddl(SYSTEM_ENV_NAMED_OBJECT)?;
    let cur_flags = query_audit_registry_policy_flags()?;

    let snap = existing_snapshot.unwrap_or(SaclConfigSnapshot {
        prev_audit_registry_flags: cur_flags,
        prev_user_sacl_sddl: remove_injected_ace_from_sddl(&cur_user_sacl),
        prev_system_sacl_sddl: remove_injected_ace_from_sddl(&cur_sys_sacl),
    });

    let target_user_sacl = inject_audit_ace_into_sddl(&cur_user_sacl);
    if target_user_sacl != cur_user_sacl {
        write_registry_key_sacl_sddl(&user_obj, &target_user_sacl)?;
    }

    let target_sys_sacl = inject_audit_ace_into_sddl(&cur_sys_sacl);
    if target_sys_sacl != cur_sys_sacl {
        write_registry_key_sacl_sddl(SYSTEM_ENV_NAMED_OBJECT, &target_sys_sacl)?;
    }

    if (cur_flags & POLICY_AUDIT_EVENT_SUCCESS) == 0 {
        let new_flags = (cur_flags & POLICY_AUDIT_EVENT_FAILURE) | POLICY_AUDIT_EVENT_SUCCESS;
        set_audit_registry_policy_flags(new_flags)?;
    }

    Ok(snap)
}

/// Cleanly restore the previous SACL on User & System `Environment` keys and previous `Audit Registry` policy.
pub fn restore_sacl_offline_auditing(
    user_sid: &str,
    prev_user_sacl_sddl: Option<&str>,
    prev_system_sacl_sddl: Option<&str>,
    prev_audit_flags: Option<u32>,
) -> Result<(), String> {
    enable_security_privilege()?;

    let mut errors = Vec::new();

    let user_obj = user_env_named_object(user_sid);
    let target_user = match prev_user_sacl_sddl {
        Some(s) => remove_injected_ace_from_sddl(s),
        None => match read_registry_key_sacl_sddl(&user_obj) {
            Ok(cur) => remove_injected_ace_from_sddl(&cur),
            Err(e) => {
                errors.push(e);
                "S:".to_string()
            }
        },
    };
    if let Err(e) = write_registry_key_sacl_sddl(&user_obj, &target_user) {
        errors.push(e);
    }

    let target_sys = match prev_system_sacl_sddl {
        Some(s) => remove_injected_ace_from_sddl(s),
        None => match read_registry_key_sacl_sddl(SYSTEM_ENV_NAMED_OBJECT) {
            Ok(cur) => remove_injected_ace_from_sddl(&cur),
            Err(e) => {
                errors.push(e);
                "S:".to_string()
            }
        },
    };
    if let Err(e) = write_registry_key_sacl_sddl(SYSTEM_ENV_NAMED_OBJECT, &target_sys) {
        errors.push(e);
    }

    if let Some(orig_flags) = prev_audit_flags {
        if (orig_flags & POLICY_AUDIT_EVENT_SUCCESS) == 0 {
            let restore_flags = if (orig_flags & POLICY_AUDIT_EVENT_FAILURE) != 0 {
                POLICY_AUDIT_EVENT_FAILURE
            } else {
                POLICY_AUDIT_EVENT_NONE
            };
            if let Err(e) = set_audit_registry_policy_flags(restore_flags) {
                errors.push(e);
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

// Elevated helper CLI IPC (`switchenv --env-audit-helper <req> <res>`)
#[derive(Debug, Serialize, Deserialize)]
enum AuditHelperRequest {
    RestoreSacl {
        user_sid: String,
        prev_user_sacl_sddl: Option<String>,
        prev_system_sacl_sddl: Option<String>,
        prev_audit_flags: Option<u32>,
    },
}

pub fn run_elevated_env_audit_helper_cli(req_path: &Path, res_path: &Path) -> Result<(), String> {
    let raw = std::fs::read_to_string(req_path)
        .map_err(|e| format!("读取审计辅助请求文件失败：{}", e))?;
    let req: AuditHelperRequest =
        serde_json::from_str(&raw).map_err(|e| format!("解析审计辅助请求失败：{}", e))?;
    let result = match req {
        AuditHelperRequest::RestoreSacl {
            user_sid,
            prev_user_sacl_sddl,
            prev_system_sacl_sddl,
            prev_audit_flags,
        } => restore_sacl_offline_auditing(
            &user_sid,
            prev_user_sacl_sddl.as_deref(),
            prev_system_sacl_sddl.as_deref(),
            prev_audit_flags,
        ),
    };
    match result {
        Ok(()) => {
            let _ = std::fs::write(res_path, "OK");
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::write(res_path, format!("ERROR:{}", e));
            Err(e)
        }
    }
}

pub fn invoke_elevated_sacl_restore(
    user_sid: &str,
    prev_user_sacl_sddl: Option<String>,
    prev_system_sacl_sddl: Option<String>,
    prev_audit_flags: Option<u32>,
) -> Result<(), String> {
    let dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("SwitchEnv");
    let _ = std::fs::create_dir_all(&dir);
    let token = Uuid::new_v4();
    let req_path = dir.join(format!("audit_req_{}.json", token));
    let res_path = dir.join(format!("audit_res_{}.txt", token));

    let req = AuditHelperRequest::RestoreSacl {
        user_sid: user_sid.to_string(),
        prev_user_sacl_sddl,
        prev_system_sacl_sddl,
        prev_audit_flags,
    };
    let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    std::fs::write(&req_path, json).map_err(|e| e.to_string())?;

    let req_s = req_path.to_string_lossy().into_owned();
    let res_s = res_path.to_string_lossy().into_owned();
    let exec_res = run_self_elevated_and_wait(&["--env-audit-helper", &req_s, &res_s]);
    let resp = std::fs::read_to_string(&res_path).unwrap_or_default();
    let _ = std::fs::remove_file(&req_path);
    let _ = std::fs::remove_file(&res_path);

    let exit_code = exec_res?;
    if let Some(err) = resp.strip_prefix("ERROR:") {
        return Err(err.to_string());
    }
    if exit_code != 0 || resp.trim() != "OK" {
        return Err(bi_err(
            format!("提权还原 SACL 子进程返回异常（退出码 {}）", exit_code),
            format!("Elevated SACL restore helper failed (exit code {})", exit_code),
        ));
    }
    Ok(())
}

// ============================================================================
// 4. Offline Security Event Log (Event ID 4663) Incremental Sync
// ============================================================================

fn extract_xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

fn extract_xml_attr_value<'a>(xml: &'a str, elem_prefix: &str, attr_prefix: &str) -> Option<&'a str> {
    let pos = xml.find(elem_prefix)?;
    let rest = &xml[pos + elem_prefix.len()..];
    let attr_pos = rest.find(attr_prefix)?;
    let after = &rest[attr_pos + attr_prefix.len()..];
    let quote = after.as_bytes().first().copied()?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let content = &after[1..];
    let end = content.find(quote as char)?;
    Some(&content[..end])
}

fn extract_event_data_field<'a>(xml: &'a str, field_name: &str) -> Option<&'a str> {
    for quote in ['\'', '"'] {
        let needle = format!("<Data Name={}{}{}>", quote, field_name, quote);
        if let Some(idx) = xml.find(&needle) {
            let after = &xml[idx + needle.len()..];
            let end = after.find("</Data>")?;
            return Some(after[..end].trim());
        }
    }
    None
}

fn unescape_basic_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_hex_or_dec_u64(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Parse a rendered Security Event 4663 XML fragment into an `EnvAccessLogEntry` if and only if
/// it represents a `KEY_QUERY_VALUE` (`0x1`) read on the System or User `Environment` registry key.
pub fn parse_security_4663_xml(
    xml: &str,
    preferred_user_sid: Option<&str>,
    current_app_dir: Option<&Path>,
) -> (Option<u64>, Option<EnvAccessLogEntry>) {
    let record_id = extract_xml_tag_value(xml, "EventRecordID").and_then(|s| s.parse::<u64>().ok());

    let Some(obj_type) = extract_event_data_field(xml, "ObjectType") else {
        return (record_id, None);
    };
    if !obj_type.eq_ignore_ascii_case("Key") {
        return (record_id, None);
    }

    let Some(access_mask_raw) = extract_event_data_field(xml, "AccessMask") else {
        return (record_id, None);
    };
    let Some(mask) = parse_hex_or_dec_u64(access_mask_raw) else {
        return (record_id, None);
    };
    // 0x1 == KEY_QUERY_VALUE
    if (mask & 0x1) == 0 {
        return (record_id, None);
    }

    let Some(obj_name_raw) = extract_event_data_field(xml, "ObjectName") else {
        return (record_id, None);
    };
    let obj_name = unescape_basic_xml(obj_name_raw);
    let Some(scope) = classify_env_registry_path(&obj_name, preferred_user_sid) else {
        return (record_id, None);
    };

    let timestamp = extract_xml_attr_value(xml, "<TimeCreated", "SystemTime=")
        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    let pid = extract_event_data_field(xml, "ProcessId")
        .and_then(parse_hex_or_dec_u64)
        .unwrap_or(0) as u32;

    let proc_path_raw = extract_event_data_field(xml, "ProcessName").unwrap_or("");
    let process_path = unescape_basic_xml(proc_path_raw);
    let process_name = Path::new(&process_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("PID {}", pid));

    let origin = classify_process_origin(pid, &process_name, &process_path, current_app_dir);
    let subject_user = extract_event_data_field(xml, "SubjectUserName")
        .map(unescape_basic_xml)
        .unwrap_or_default();

    let detail = if is_en() {
        if subject_user.is_empty() {
            format!("Security Event 4663 (AccessMask {})", access_mask_raw)
        } else {
            format!(
                "Security Event 4663 (User: {}, AccessMask {})",
                subject_user, access_mask_raw
            )
        }
    } else if subject_user.is_empty() {
        format!("Windows 安全事件 4663（访问掩码 {}）", access_mask_raw)
    } else {
        format!(
            "Windows 安全事件 4663（账户：{}，访问掩码 {}）",
            subject_user, access_mask_raw
        )
    };

    let entry = EnvAccessLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp,
        scope,
        origin,
        channel: EnvAccessCaptureChannel::OfflineSacl,
        access_kind: EnvAccessKind::RegistryAudit,
        target_key: "*".to_string(),
        item_count: 1,
        process_id: pid,
        process_name,
        process_path,
        parent_pid: None,
        parent_name: None,
        hit: true,
        detail,
        is_background_check: false,
        event_record_id: record_id,
    };

    (record_id, Some(entry))
}

fn classify_process_origin(
    pid: u32,
    process_name: &str,
    process_path: &str,
    current_app_dir: Option<&Path>,
) -> EnvAccessOrigin {
    if pid == std::process::id() {
        return EnvAccessOrigin::SelfGui;
    }
    if let Some(dir) = current_app_dir {
        if let Some(parent) = Path::new(process_path).parent() {
            if parent.as_os_str().eq_ignore_ascii_case(dir.as_os_str()) {
                if process_name.eq_ignore_ascii_case("switchenv-cli.exe") {
                    return EnvAccessOrigin::SelfCli;
                }
                if process_name.eq_ignore_ascii_case("switchenv.exe") {
                    return EnvAccessOrigin::SelfGui;
                }
            }
        }
    }
    EnvAccessOrigin::External
}

fn render_evt_xml(event_handle: EVT_HANDLE) -> Option<String> {
    unsafe {
        let mut buf_used = 0u32;
        let mut prop_count = 0u32;
        let _ = EvtRender(
            EVT_HANDLE(0),
            event_handle,
            EvtRenderEventXml.0,
            0,
            None,
            &mut buf_used,
            &mut prop_count,
        );
        if buf_used == 0 {
            return None;
        }
        let u16_len = ((buf_used as usize) + 1) / 2 + 2;
        let mut buf = vec![0u16; u16_len];
        EvtRender(
            EVT_HANDLE(0),
            event_handle,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut buf_used,
            &mut prop_count,
        )
        .ok()?;
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..nul]))
    }
}

/// Incrementally pull unread Security Event 4663 registry-read records into `Storage`.
/// When `etw_active_since` is `Some(since)`, events occurring at or after `since` were already
/// evaluated with exact variable-name (`ValueName`) precision by Live Kernel ETW, so only
/// `last_security_record_id` is advanced without re-inserting coarse key-level 4663 rows.
pub fn sync_offline_security_4663_logs(
    storage: &Storage,
    preferred_user_sid: Option<&str>,
    etw_active_since: Option<DateTime<Utc>>,
) -> Result<usize, String> {
    let meta = storage.load_env_audit_meta().map_err(|e| {
        bi_err(
            format!("读取审计元数据失败：{}", e),
            format!("Failed to load audit metadata: {}", e),
        )
    })?;
    if !meta.enabled || !meta.sacl_offline {
        return Ok(0);
    }

    enable_security_privilege()?;

    let watch_snap = LiveWatchSnapshot::from_storage(storage);
    let mut last_id = meta.last_security_record_id;
    let channel_w = to_wide_nul("Security");

    // Detect if the Windows Security Event Log was cleared (causing EventRecordID to reset below `last_id`).
    if last_id > 0 {
        let probe_xpath = to_wide_nul("*[System[(EventID=4663)]]");
        unsafe {
            if let Ok(qh) = EvtQuery(
                EVT_HANDLE(0),
                PCWSTR(channel_w.as_ptr()),
                PCWSTR(probe_xpath.as_ptr()),
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            ) {
                let mut h_arr = [0isize; 1];
                let mut ret = 0u32;
                if EvtNext(qh, &mut h_arr, 100, 0, &mut ret).is_ok() && ret == 1 {
                    let eh = EVT_HANDLE(h_arr[0]);
                    if let Some(xml) = render_evt_xml(eh) {
                        if let Some(newest_id) = extract_xml_tag_value(&xml, "EventRecordID")
                            .and_then(|s| s.parse::<u64>().ok())
                        {
                            if newest_id < last_id {
                                last_id = 0;
                            }
                        }
                    }
                    let _ = EvtClose(eh);
                }
                let _ = EvtClose(qh);
            }
        }
    }

    let (xpath, flags, max_scan) = if last_id > 0 {
        (
            format!(
                "*[System[(EventID=4663) and (EventRecordID > {})]]",
                last_id
            ),
            EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
            1000usize,
        )
    } else {
        (
            "*[System[(EventID=4663)]]".to_string(),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            300usize,
        )
    };
    let xpath_w = to_wide_nul(&xpath);

    let self_pid = std::process::id();
    let app_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let cutoff_initial = Utc::now() - chrono::Duration::hours(24);

    let mut max_seen_id = last_id;
    let mut matched_entries = Vec::new();

    unsafe {
        let query_handle = EvtQuery(
            EVT_HANDLE(0),
            PCWSTR(channel_w.as_ptr()),
            PCWSTR(xpath_w.as_ptr()),
            flags,
        )
        .map_err(|e| {
            bi_err(
                format!("查询 Windows 安全事件日志失败：{}", e),
                format!("EvtQuery(Security) failed: {}", e),
            )
        })?;

        let mut scanned = 0usize;
        let mut raw_handles = [0isize; 32];
        while scanned < max_scan {
            let mut returned = 0u32;
            let next_res = EvtNext(query_handle, &mut raw_handles, 200, 0, &mut returned);
            if next_res.is_err() || returned == 0 {
                if let Err(ref err) = next_res {
                    if err.code() != ERROR_NO_MORE_ITEMS.to_hresult() && returned == 0 {
                        break;
                    }
                }
                break;
            }

            for &h_raw in &raw_handles[..returned as usize] {
                let evt_h = EVT_HANDLE(h_raw);
                scanned += 1;
                if let Some(xml) = render_evt_xml(evt_h) {
                    let (rec_id, parsed) =
                        parse_security_4663_xml(&xml, preferred_user_sid, app_dir.as_deref());
                    if let Some(rid) = rec_id {
                        if rid > max_seen_id {
                            max_seen_id = rid;
                        }
                    }
                    if let Some(mut entry) = parsed {
                        // Current running desktop GUI process is already tracked via `SelfHook`;
                        // events during an active Live Kernel ETW session (`timestamp >= etw_active_since`)
                        // are already captured/filtered with exact `ValueName` precision by ETW.
                        let covered_by_live_etw = etw_active_since
                            .is_some_and(|since| entry.timestamp >= since);
                        if entry.process_id != self_pid
                            && !covered_by_live_etw
                            && (last_id > 0 || entry.timestamp >= cutoff_initial)
                        {
                            if watch_snap.filter.filter_enabled {
                                let matched = watch_snap.matched_keys_for_scope(entry.scope);
                                if matched.is_empty() {
                                    let _ = EvtClose(evt_h);
                                    continue;
                                }
                                let (tkey, cnt) =
                                    watch_snap.filter.format_wildcard_target(matched, "*", 1);
                                entry.target_key = tkey;
                                entry.item_count = cnt;
                            }
                            matched_entries.push(entry);
                        }
                    }
                }
                let _ = EvtClose(evt_h);
            }
        }
        let _ = EvtClose(query_handle);
    }

    if last_id == 0 {
        // Reverse scan collected newest-first; sort chronologically before inserting.
        matched_entries.sort_by_key(|e| e.timestamp);
    }

    let mut inserted = 0usize;
    if !matched_entries.is_empty() {
        inserted = storage
            .record_env_access_logs(&matched_entries)
            .map_err(|e| e.to_string())?;
    }
    if max_seen_id > last_id {
        let _ = storage.update_last_security_record_id(max_seen_id);
    }
    Ok(inserted)
}

// ============================================================================
// 5. Live Kernel ETW Trace Session (`Kernel-Registry` + `Kernel-Process`)
// ============================================================================

enum RawEtwHit {
    ProcessStart {
        pid: u32,
        ppid: u32,
        image_name: String,
    },
    QueryValue {
        timestamp: DateTime<Utc>,
        pid: u32,
        scope: EnvScope,
        value_name: String,
        status: u32,
    },
    EnumerateValue {
        timestamp: DateTime<Utc>,
        pid: u32,
        scope: EnvScope,
        status: u32,
    },
}

#[derive(Debug, Clone, Default)]
struct LiveWatchSnapshot {
    filter: EnvWatchFilter,
    matched_system_keys: Vec<String>,
    matched_user_keys: Vec<String>,
    reg_names_refreshed_at: Option<Instant>,
}

impl LiveWatchSnapshot {
    fn from_storage(storage: &Storage) -> Self {
        Self::from_filter(storage.load_env_watch_filter())
    }

    fn from_filter(filter: EnvWatchFilter) -> Self {
        let (matched_system_keys, matched_user_keys, reg_names_refreshed_at) =
            if filter.filter_enabled {
                let sys_names = list_env_registry_key_names(EnvScope::System);
                let usr_names = list_env_registry_key_names(EnvScope::User);
                let ms = filter
                    .match_enumerated_keys(EnvScope::System, sys_names.iter().map(|s| s.as_str()))
                    .unwrap_or_default();
                let mu = filter
                    .match_enumerated_keys(EnvScope::User, usr_names.iter().map(|s| s.as_str()))
                    .unwrap_or_default();
                (ms, mu, Some(Instant::now()))
            } else {
                (Vec::new(), Vec::new(), None)
            };
        Self {
            filter,
            matched_system_keys,
            matched_user_keys,
            reg_names_refreshed_at,
        }
    }

    fn matched_keys_for_scope(&self, scope: EnvScope) -> &[String] {
        match scope {
            EnvScope::System => &self.matched_system_keys,
            EnvScope::User => &self.matched_user_keys,
        }
    }
}

struct EtwCallbackContext {
    self_pid: u32,
    preferred_user_sid: Option<String>,
    paused: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    watch_state: Arc<RwLock<LiveWatchSnapshot>>,
    tx: Sender<RawEtwHit>,
    /// Kernel `KeyObject` pointer -> classified `EnvScope` (System or User).
    env_key_objects: Mutex<HashMap<u64, EnvScope>>,
    /// Potential parent base `KeyObject` pointer -> lowercase kernel path (e.g. `\registry\user\<sid>`).
    parent_base_objects: Mutex<HashMap<u64, String>>,
}

impl EtwCallbackContext {
    fn handle_record(&self, record: &EVENT_RECORD) {
        if self.stop_flag.load(Ordering::Relaxed) || self.paused.load(Ordering::Relaxed) {
            return;
        }

        let header = &record.EventHeader;
        let provider = header.ProviderId;
        let event_id = header.EventDescriptor.Id;
        let version = header.EventDescriptor.Version;
        let pid = header.ProcessId;
        let is_64bit = (header.Flags & (EVENT_HEADER_FLAG_64_BIT_HEADER as u16)) != 0
            || cfg!(target_pointer_width = "64");

        if record.UserData.is_null() || record.UserDataLength == 0 {
            return;
        }
        let buf = unsafe {
            std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize)
        };

        if provider == GUID_KERNEL_PROCESS {
            if event_id == 1 {
                self.parse_kernel_process_start(buf, version);
            }
            return;
        }

        if provider != GUID_KERNEL_REGISTRY {
            return;
        }

        match event_id {
            // Event 1: CreateKey, Event 2: OpenKey
            1 | 2 => self.handle_open_or_create_key(buf, is_64bit),
            // Event 7: QueryValueKey
            7 => {
                if pid != self.self_pid {
                    self.handle_query_value_key(buf, is_64bit, pid, header.TimeStamp);
                }
            }
            // Event 9: EnumerateValueKey
            9 => {
                if pid != self.self_pid {
                    self.handle_enumerate_value_key(buf, is_64bit, pid, header.TimeStamp);
                }
            }
            // Event 13: CloseKey (Opcode 44, Keyword 0x1)
            13 => self.handle_close_key(buf, is_64bit),
            _ => {}
        }
    }

    fn parse_kernel_process_start(&self, buf: &[u8], version: u8) {
        let mut off = 0usize;
        let Some(new_pid) = read_u32_le(buf, &mut off) else {
            return;
        };
        let ppid = match version {
            0 => {
                let _create_time = read_u64_le(buf, &mut off);
                let Some(pp) = read_u32_le(buf, &mut off) else {
                    return;
                };
                let _session = read_u32_le(buf, &mut off);
                pp
            }
            1 | 2 => {
                let _create_time = read_u64_le(buf, &mut off);
                let Some(pp) = read_u32_le(buf, &mut off) else {
                    return;
                };
                let _session = read_u32_le(buf, &mut off);
                let _flags = read_u32_le(buf, &mut off);
                pp
            }
            _ => {
                // v3+: ProcessSequenceNumber(u64), CreateTime(u64), ParentProcessID(u32),
                // ParentProcessSequenceNumber(u64), SessionID(u32), Flags(u32),
                // ProcessTokenElevationType(u32), ProcessTokenIsElevated(u32), MandatoryLabel(SID)
                let _seq = read_u64_le(buf, &mut off);
                let _create_time = read_u64_le(buf, &mut off);
                let Some(pp) = read_u32_le(buf, &mut off) else {
                    return;
                };
                let _pseq = read_u64_le(buf, &mut off);
                let _session = read_u32_le(buf, &mut off);
                let _flags = read_u32_le(buf, &mut off);
                let _elev_type = read_u32_le(buf, &mut off);
                let _is_elev = read_u32_le(buf, &mut off);
                // Skip variable-length Windows SID (`Revision` + `SubAuthorityCount` + 6-byte Auth + N*4 SubAuth)
                if off + 8 > buf.len() {
                    return;
                }
                let sub_cnt = buf[off + 1] as usize;
                let sid_len = 8 + 4 * sub_cnt;
                if off + sid_len > buf.len() {
                    return;
                }
                off += sid_len;
                pp
            }
        };

        if let Some(image_name) = read_utf16_z(buf, &mut off) {
            if !image_name.is_empty() {
                let _ = self.tx.send(RawEtwHit::ProcessStart {
                    pid: new_pid,
                    ppid,
                    image_name,
                });
            }
        }
    }

    fn handle_open_or_create_key(&self, buf: &[u8], is_64bit: bool) {
        let mut off = 0usize;
        let Some(base_obj) = read_ptr_le(buf, &mut off, is_64bit) else {
            return;
        };
        let Some(key_obj) = read_ptr_le(buf, &mut off, is_64bit) else {
            return;
        };
        let Some(status) = read_u32_le(buf, &mut off) else {
            return;
        };
        let _disposition = read_u32_le(buf, &mut off);
        if status != 0 || key_obj == 0 {
            return;
        }
        let base_name = read_utf16_z(buf, &mut off).unwrap_or_default();
        let rel_name = read_utf16_z(buf, &mut off).unwrap_or_default();

        let full_path = if !base_name.is_empty() && !rel_name.is_empty() {
            format!(
                "{}\\{}",
                base_name.trim_end_matches('\\'),
                rel_name.trim_start_matches('\\')
            )
        } else if !base_name.is_empty() {
            base_name
        } else if base_obj != 0 && !rel_name.is_empty() {
            let bases = self.parent_base_objects.lock().unwrap();
            if let Some(parent_path) = bases.get(&base_obj) {
                format!("{}\\{}", parent_path, rel_name.trim_start_matches('\\'))
            } else {
                rel_name
            }
        } else {
            rel_name
        };

        if let Some(scope) =
            classify_env_registry_path(&full_path, self.preferred_user_sid.as_deref())
        {
            self.parent_base_objects.lock().unwrap().remove(&key_obj);
            let mut map = self.env_key_objects.lock().unwrap();
            if map.len() > 4096 {
                map.clear();
            }
            map.insert(key_obj, scope);
        } else {
            // Ensure recycled kernel `_CM_KEY_BODY` pointers never retain a stale `EnvScope`
            self.env_key_objects.lock().unwrap().remove(&key_obj);
            if is_potential_parent_env_base(&full_path) {
                let mut bases = self.parent_base_objects.lock().unwrap();
                if bases.len() > 2048 {
                    bases.clear();
                }
                bases.insert(
                    key_obj,
                    full_path.trim().trim_end_matches('\\').to_ascii_lowercase(),
                );
            } else {
                self.parent_base_objects.lock().unwrap().remove(&key_obj);
            }
        }
    }

    fn resolve_key_scope(&self, key_obj: u64, key_name: &str) -> Option<EnvScope> {
        if !key_name.is_empty() {
            if let Some(scope) =
                classify_env_registry_path(key_name, self.preferred_user_sid.as_deref())
            {
                if key_obj != 0 {
                    let mut map = self.env_key_objects.lock().unwrap();
                    if map.len() <= 4096 {
                        map.insert(key_obj, scope);
                    }
                }
                return Some(scope);
            }
            if key_obj != 0 {
                self.env_key_objects.lock().unwrap().remove(&key_obj);
            }
            return None;
        }
        if key_obj != 0 {
            if let Some(&scope) = self.env_key_objects.lock().unwrap().get(&key_obj) {
                return Some(scope);
            }
        }
        None
    }

    fn handle_query_value_key(&self, buf: &[u8], is_64bit: bool, pid: u32, ts_filetime: i64) {
        let mut off = 0usize;
        let Some(key_obj) = read_ptr_le(buf, &mut off, is_64bit) else {
            return;
        };
        let Some(status) = read_u32_le(buf, &mut off) else {
            return;
        };
        let _info_class = read_u32_le(buf, &mut off);
        let _data_size = read_u32_le(buf, &mut off);
        let key_name = read_utf16_z(buf, &mut off).unwrap_or_default();

        let Some(scope) = self.resolve_key_scope(key_obj, &key_name) else {
            return;
        };
        let value_name = read_utf16_z(buf, &mut off).unwrap_or_default();
        let display_val = if value_name.trim().is_empty() {
            "(Default)".to_string()
        } else {
            value_name
        };

        if let Ok(snap) = self.watch_state.read() {
            if !snap.filter.matches_key(scope, &display_val) {
                return;
            }
        }

        let _ = self.tx.send(RawEtwHit::QueryValue {
            timestamp: filetime_i64_to_utc(ts_filetime),
            pid,
            scope,
            value_name: display_val,
            status,
        });
    }

    fn handle_enumerate_value_key(&self, buf: &[u8], is_64bit: bool, pid: u32, ts_filetime: i64) {
        let mut off = 0usize;
        let Some(key_obj) = read_ptr_le(buf, &mut off, is_64bit) else {
            return;
        };
        let Some(status) = read_u32_le(buf, &mut off) else {
            return;
        };
        if status == NT_STATUS_NO_MORE_ENTRIES {
            return;
        }
        let _index = read_u32_le(buf, &mut off);
        let _info_class = read_u32_le(buf, &mut off);
        let _data_size = read_u32_le(buf, &mut off);
        let key_name = read_utf16_z(buf, &mut off).unwrap_or_default();

        let Some(scope) = self.resolve_key_scope(key_obj, &key_name) else {
            return;
        };

        let _ = self.tx.send(RawEtwHit::EnumerateValue {
            timestamp: filetime_i64_to_utc(ts_filetime),
            pid,
            scope,
            status,
        });
    }

    fn handle_close_key(&self, buf: &[u8], is_64bit: bool) {
        let mut off = 0usize;
        if let Some(key_obj) = read_ptr_le(buf, &mut off, is_64bit) {
            if key_obj != 0 {
                self.env_key_objects.lock().unwrap().remove(&key_obj);
                self.parent_base_objects.lock().unwrap().remove(&key_obj);
            }
        }
    }
}

unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if event_record.is_null() {
            return;
        }
        let rec = &*event_record;
        if rec.UserContext.is_null() {
            return;
        }
        let ctx = &*(rec.UserContext as *const EtwCallbackContext);
        ctx.handle_record(rec);
    }));
}

unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    let ctx_ptr = (*logfile).Context;
    if ctx_ptr.is_null() {
        return 1;
    }
    let ctx = &*(ctx_ptr as *const EtwCallbackContext);
    if ctx.stop_flag.load(Ordering::Acquire) {
        0
    } else {
        1
    }
}

fn make_trace_properties_buffer() -> (Vec<u64>, Vec<u16>) {
    let name_w = to_wide_nul(ETW_SESSION_NAME);
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total_bytes = props_size + name_w.len() * 2 + 16;
    let mut aligned = vec![0u64; (total_bytes + 7) / 8];
    unsafe {
        let props = aligned.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*props).Wnode.BufferSize = total_bytes as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 2; // SystemTime (FILETIME)
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).BufferSize = 16; // 16 KiB buffers
        (*props).FlushTimer = 1; // 1-second flush latency
        (*props).LoggerNameOffset = props_size as u32;
    }
    (aligned, name_w)
}

fn stop_etw_session_by_name() {
    let (mut buf, name_w) = make_trace_properties_buffer();
    unsafe {
        let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_w.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

// ============================================================================
// 6. Dual-Engine Background Coordinator (`EnvAuditMonitor`)
// ============================================================================

struct PendingAggregatedEvent {
    first_seen: Instant,
    last_seen: Instant,
    entry: EnvAccessLogEntry,
}

pub struct EnvAuditMonitor {
    status: Arc<Mutex<EnvAuditEngineStatus>>,
    etw_active_since: Arc<Mutex<Option<DateTime<Utc>>>>,
    paused: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    watch_state: Arc<RwLock<LiveWatchSnapshot>>,
    session_lifecycle_lock: Arc<Mutex<()>>,
    etw_thread: Option<JoinHandle<()>>,
    sink_thread: Option<JoinHandle<()>>,
}

impl Default for EnvAuditMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvAuditMonitor {
    pub fn new() -> Self {
        Self {
            status: Arc::new(Mutex::new(EnvAuditEngineStatus {
                is_elevated: is_process_elevated(),
                ..EnvAuditEngineStatus::default()
            })),
            etw_active_since: Arc::new(Mutex::new(None)),
            paused: Arc::new(AtomicBool::new(false)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            watch_state: Arc::new(RwLock::new(LiveWatchSnapshot::default())),
            session_lifecycle_lock: Arc::new(Mutex::new(())),
            etw_thread: None,
            sink_thread: None,
        }
    }

    /// Hot-reload watch rules, active profile keys, and scope registry key names into memory
    /// without restarting the live Kernel ETW trace session.
    pub fn refresh_watch_filter(&self, storage: &Storage) {
        let next = LiveWatchSnapshot::from_storage(storage);
        if let Ok(mut guard) = self.watch_state.write() {
            *guard = next;
        }
    }

    pub fn status_snapshot(&self) -> EnvAuditEngineStatus {
        let mut s = self.status.lock().unwrap().clone();
        s.paused = self.paused.load(Ordering::Acquire);
        s.is_elevated = is_process_elevated();
        s
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
        self.status.lock().unwrap().paused = paused;
    }

    pub fn stop(&mut self) {
        {
            let _guard = self.session_lifecycle_lock.lock().unwrap();
            self.stop_flag.store(true, Ordering::Release);
            stop_etw_session_by_name();
        }
        if let Some(h) = self.etw_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.sink_thread.take() {
            let _ = h.join();
        }
        *self.etw_active_since.lock().unwrap() = None;
        let mut st = self.status.lock().unwrap();
        st.etw_running = false;
    }

    /// Reconcile live ETW trace session and Registry SACL / Security Event 4663 offline auditing
    /// with the latest persisted audit settings in `Storage`.
    pub fn reconfigure(&mut self, storage: Arc<Storage>, waker: Option<Waker>) {
        self.stop();

        let meta = storage.load_env_audit_meta().unwrap_or_default();
        self.refresh_watch_filter(&storage);
        let elevated = is_process_elevated();
        let user_sid = current_user_sid_string();

        {
            let mut st = self.status.lock().unwrap();
            st.enabled = meta.enabled;
            st.is_elevated = elevated;
            st.sacl_enabled_setting = meta.sacl_offline;
            st.etw_running = false;
            st.etw_error = None;
            st.sacl_error = None;
        }

        // If auditing or SACL offline mode was turned off, restore any SACL previously installed by SwitchEnv.
        if (!meta.enabled || !meta.sacl_offline) && meta.sacl_configured_by_app {
            if let Some(ref sid) = user_sid {
                let restore_res = if elevated {
                    restore_sacl_offline_auditing(
                        sid,
                        meta.prev_user_sacl_sddl.as_deref(),
                        meta.prev_system_sacl_sddl.as_deref(),
                        meta.prev_audit_registry_flags,
                    )
                } else {
                    invoke_elevated_sacl_restore(
                        sid,
                        meta.prev_user_sacl_sddl.clone(),
                        meta.prev_system_sacl_sddl.clone(),
                        meta.prev_audit_registry_flags,
                    )
                };
                match restore_res {
                    Ok(()) => {
                        let _ = storage.update_env_audit_sacl_state(false, None, None, None);
                        self.status.lock().unwrap().sacl_active = false;
                    }
                    Err(e) => {
                        self.status.lock().unwrap().sacl_error = Some(e);
                    }
                }
            }
        }

        if !meta.enabled {
            return;
        }

        if !elevated {
            let mut st = self.status.lock().unwrap();
            st.sacl_active = meta.sacl_configured_by_app;
            return;
        }

        // 1. Configure SACL + Audit Registry policy if offline SACL mode is enabled.
        if meta.sacl_offline {
            if let Some(ref sid) = user_sid {
                let existing = if meta.sacl_configured_by_app {
                    Some(SaclConfigSnapshot {
                        prev_audit_registry_flags: meta.prev_audit_registry_flags.unwrap_or(0),
                        prev_user_sacl_sddl: meta.prev_user_sacl_sddl.clone().unwrap_or_default(),
                        prev_system_sacl_sddl: meta
                            .prev_system_sacl_sddl
                            .clone()
                            .unwrap_or_default(),
                    })
                } else {
                    None
                };
                match apply_sacl_offline_auditing(sid, existing) {
                    Ok(snap) => {
                        let _ = storage.update_env_audit_sacl_state(
                            true,
                            Some(snap.prev_audit_registry_flags),
                            Some(&snap.prev_user_sacl_sddl),
                            Some(&snap.prev_system_sacl_sddl),
                        );
                        self.status.lock().unwrap().sacl_active = true;
                    }
                    Err(e) => {
                        let mut st = self.status.lock().unwrap();
                        st.sacl_active = false;
                        st.sacl_error = Some(e);
                    }
                }
            }
        } else {
            self.status.lock().unwrap().sacl_active = false;
        }

        // 2. Perform initial offline Security 4663 incremental catch-up immediately (before ETW starts).
        if meta.sacl_offline {
            match sync_offline_security_4663_logs(&storage, user_sid.as_deref(), None) {
                Ok(cnt) => {
                    self.status.lock().unwrap().last_offline_sync_count = cnt;
                    if cnt > 0 {
                        bump_env_audit_epoch();
                        if let Some(ref w) = waker {
                            w.wake();
                        }
                    }
                }
                Err(e) => {
                    let mut st = self.status.lock().unwrap();
                    if st.sacl_error.is_none() {
                        st.sacl_error = Some(e);
                    }
                }
            }
        }

        // 3. Spawn live Kernel ETW trace consumer thread + aggregation sink thread.
        let stop_flag = Arc::new(AtomicBool::new(false));
        self.stop_flag = stop_flag.clone();
        let paused = self.paused.clone();
        let status_arc = self.status.clone();
        let (tx, rx) = mpsc::channel::<RawEtwHit>();

        let sink_storage = storage.clone();
        let sink_waker = waker.clone();
        let sink_stop = stop_flag.clone();
        let sink_paused = paused.clone();
        let sink_sid = user_sid.clone();
        let sink_sacl_enabled = meta.sacl_offline;
        let sink_status = status_arc.clone();
        let sink_watch = self.watch_state.clone();
        let sink_etw_since = self.etw_active_since.clone();

        let sink_handle = thread::Builder::new()
            .name("switchenv-audit-sink".to_string())
            .spawn(move || {
                run_audit_sink_loop(
                    rx,
                    sink_storage,
                    sink_waker,
                    sink_stop,
                    sink_paused,
                    sink_sid,
                    sink_sacl_enabled,
                    sink_status,
                    sink_etw_since,
                    sink_watch,
                );
            })
            .ok();

        let etw_stop = stop_flag.clone();
        let etw_paused = paused.clone();
        let etw_status = status_arc.clone();
        let etw_since = self.etw_active_since.clone();
        let etw_lifecycle = self.session_lifecycle_lock.clone();
        let etw_watch = self.watch_state.clone();
        let etw_waker = waker;

        let etw_handle = thread::Builder::new()
            .name("switchenv-etw-trace".to_string())
            .spawn(move || {
                run_live_etw_trace_thread(
                    tx,
                    user_sid,
                    etw_paused,
                    etw_stop,
                    etw_watch,
                    etw_lifecycle,
                    etw_status,
                    etw_since,
                    etw_waker,
                );
            })
            .ok();

        self.sink_thread = sink_handle;
        self.etw_thread = etw_handle;
    }

    pub fn sync_offline_now(&self, storage: &Storage, notify_ui: bool, waker: Option<&Waker>) {
        if !is_process_elevated() || self.paused.load(Ordering::Acquire) {
            return;
        }
        let sid = current_user_sid_string();
        let active_since = *self.etw_active_since.lock().unwrap();
        if let Ok(cnt) = sync_offline_security_4663_logs(storage, sid.as_deref(), active_since) {
            if cnt > 0 {
                self.status.lock().unwrap().last_offline_sync_count += cnt;
                if notify_ui {
                    bump_env_audit_epoch();
                    if let Some(w) = waker {
                        w.wake();
                    }
                }
            }
        }
    }
}

impl Drop for EnvAuditMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_live_etw_trace_thread(
    tx: Sender<RawEtwHit>,
    preferred_user_sid: Option<String>,
    paused: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    watch_state: Arc<RwLock<LiveWatchSnapshot>>,
    lifecycle_lock: Arc<Mutex<()>>,
    status: Arc<Mutex<EnvAuditEngineStatus>>,
    etw_active_since: Arc<Mutex<Option<DateTime<Utc>>>>,
    waker: Option<Waker>,
) {
    unsafe {
        let (trace_handle, ctx_ptr) = {
            let _guard = lifecycle_lock.lock().unwrap();
            if stop_flag.load(Ordering::Acquire) {
                return;
            }

            // Clean up any stale session left over from an abnormal termination.
            stop_etw_session_by_name();

            let (mut prop_buf, mut session_name_w) = make_trace_properties_buffer();
            let mut session_handle = CONTROLTRACE_HANDLE::default();
            let props_ptr = prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            let start_err = StartTraceW(
                &mut session_handle,
                PCWSTR(session_name_w.as_ptr()),
                props_ptr,
            );
            if start_err != ERROR_SUCCESS {
                let mut st = status.lock().unwrap();
                st.etw_running = false;
                st.etw_error = Some(bi_err(
                    format!("启动内核 ETW 会话失败：{:?}", start_err),
                    format!("StartTraceW failed: {:?}", start_err),
                ));
                if let Some(ref w) = waker {
                    w.wake();
                }
                return;
            }

            let _ = EnableTraceEx2(
                session_handle,
                &GUID_KERNEL_PROCESS,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                KERNEL_PROCESS_KEYWORDS,
                0,
                0,
                None,
            );

            let enable_reg_err = EnableTraceEx2(
                session_handle,
                &GUID_KERNEL_REGISTRY,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                KERNEL_REGISTRY_KEYWORDS,
                0,
                0,
                None,
            );
            if enable_reg_err != ERROR_SUCCESS {
                stop_etw_session_by_name();
                let mut st = status.lock().unwrap();
                st.etw_running = false;
                st.etw_error = Some(bi_err(
                    format!("启用 Kernel-Registry 跟踪失败：{:?}", enable_reg_err),
                    format!("EnableTraceEx2(Kernel-Registry) failed: {:?}", enable_reg_err),
                ));
                if let Some(ref w) = waker {
                    w.wake();
                }
                return;
            }

            let ctx = Box::new(EtwCallbackContext {
                self_pid: std::process::id(),
                preferred_user_sid,
                paused,
                stop_flag: stop_flag.clone(),
                watch_state,
                tx,
                env_key_objects: Mutex::new(HashMap::with_capacity(64)),
                parent_base_objects: Mutex::new(HashMap::with_capacity(128)),
            });
            let ctx_ptr = Box::into_raw(ctx);

            let mut logfile = EVENT_TRACE_LOGFILEW::default();
            logfile.LoggerName = PWSTR(session_name_w.as_mut_ptr());
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
            logfile.BufferCallback = Some(etw_buffer_callback);
            logfile.Context = ctx_ptr as *mut c_void;

            let trace_handle: PROCESSTRACE_HANDLE = OpenTraceW(&mut logfile);
            if trace_handle.Value == u64::MAX || trace_handle.Value == 0 {
                let open_err = GetLastError();
                let _ = Box::from_raw(ctx_ptr);
                stop_etw_session_by_name();
                let mut st = status.lock().unwrap();
                st.etw_running = false;
                st.etw_error = Some(bi_err(
                    format!("打开实时 ETW 流失败：{:?}", open_err),
                    format!("OpenTraceW failed: {:?}", open_err),
                ));
                if let Some(ref w) = waker {
                    w.wake();
                }
                return;
            }

            {
                *etw_active_since.lock().unwrap() = Some(Utc::now());
                let mut st = status.lock().unwrap();
                st.etw_running = true;
                st.etw_error = None;
            }
            if let Some(ref w) = waker {
                w.wake();
            }
            (trace_handle, ctx_ptr)
        };

        if !stop_flag.load(Ordering::Acquire) {
            let _ = ProcessTrace(&[trace_handle], None, None);
        }
        let _ = CloseTrace(trace_handle);
        stop_etw_session_by_name();
        let _ = Box::from_raw(ctx_ptr);

        *etw_active_since.lock().unwrap() = None;
        status.lock().unwrap().etw_running = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn run_audit_sink_loop(
    rx: Receiver<RawEtwHit>,
    storage: Arc<Storage>,
    waker: Option<Waker>,
    stop_flag: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    preferred_user_sid: Option<String>,
    sacl_enabled: bool,
    status: Arc<Mutex<EnvAuditEngineStatus>>,
    etw_active_since: Arc<Mutex<Option<DateTime<Utc>>>>,
    watch_state: Arc<RwLock<LiveWatchSnapshot>>,
) {
    let mut proc_cache = ProcessCache::new();
    let app_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    // Key: (pid, scope_u8, is_enum, normalized_key) -> PendingAggregatedEvent
    let mut pending: BTreeMap<(u32, u8, bool, String), PendingAggregatedEvent> = BTreeMap::new();
    let burst_window = Duration::from_millis(240);
    let max_hold = Duration::from_millis(800);
    let mut last_offline_poll = Instant::now();
    let mut last_watch_refresh = Instant::now();

    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(hit) => match hit {
                RawEtwHit::ProcessStart {
                    pid,
                    ppid,
                    image_name,
                } => {
                    proc_cache.record_process_start(pid, ppid, &image_name);
                }
                RawEtwHit::QueryValue {
                    timestamp,
                    pid,
                    scope,
                    value_name,
                    status: nt_status,
                } => {
                    if paused.load(Ordering::Relaxed) {
                        continue;
                    }
                    let scope_tag = if scope == EnvScope::System { 1 } else { 0 };
                    let norm_k = value_name.to_ascii_uppercase();
                    let agg_key = (pid, scope_tag, false, norm_k);
                    let now_inst = Instant::now();
                    let is_hit = nt_status == 0;

                    if let Some(existing) = pending.get_mut(&agg_key) {
                        // Collapse probe-length + read-data double `NtQueryValueKey` calls into one clean row!
                        existing.last_seen = now_inst;
                        if is_hit {
                            existing.entry.hit = true;
                            existing.entry.detail = format_etw_status_detail(0, false);
                        }
                    } else {
                        let (pname, ppath, ppid, pparent) = proc_cache.resolve(pid);
                        let origin =
                            classify_process_origin(pid, &pname, &ppath, app_dir.as_deref());
                        let entry = EnvAccessLogEntry {
                            id: Uuid::new_v4().to_string(),
                            timestamp,
                            scope,
                            origin,
                            channel: EnvAccessCaptureChannel::KernelEtw,
                            access_kind: EnvAccessKind::SingleKey,
                            target_key: value_name,
                            item_count: 1,
                            process_id: pid,
                            process_name: pname,
                            process_path: ppath,
                            parent_pid: ppid,
                            parent_name: pparent,
                            hit: is_hit,
                            detail: format_etw_status_detail(nt_status, false),
                            is_background_check: false,
                            event_record_id: None,
                        };
                        pending.insert(
                            agg_key,
                            PendingAggregatedEvent {
                                first_seen: now_inst,
                                last_seen: now_inst,
                                entry,
                            },
                        );
                    }
                }
                RawEtwHit::EnumerateValue {
                    timestamp,
                    pid,
                    scope,
                    status: nt_status,
                } => {
                    if paused.load(Ordering::Relaxed) {
                        continue;
                    }
                    // Lazily refresh registry key names at most once every 30s on actual enumeration
                    // so idle background operation never touches SACL-instrumented registry keys.
                    let need_lazy_reg_refresh = watch_state.read().ok().is_some_and(|s| {
                        s.filter.filter_enabled
                            && s.reg_names_refreshed_at
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
                    });
                    if need_lazy_reg_refresh {
                        let refreshed = LiveWatchSnapshot::from_storage(&storage);
                        if let Ok(mut guard) = watch_state.write() {
                            *guard = refreshed;
                        }
                    }

                    let enum_target_key = if let Ok(snap) = watch_state.read() {
                        if snap.filter.filter_enabled {
                            let matched = snap.matched_keys_for_scope(scope);
                            if matched.is_empty() {
                                continue;
                            }
                            snap.filter.format_wildcard_target(matched, "*", 1).0
                        } else {
                            "*".to_string()
                        }
                    } else {
                        "*".to_string()
                    };

                    let scope_tag = if scope == EnvScope::System { 1 } else { 0 };
                    let agg_key = (pid, scope_tag, true, "*".to_string());
                    let now_inst = Instant::now();

                    if let Some(existing) = pending.get_mut(&agg_key) {
                        existing.last_seen = now_inst;
                        existing.entry.item_count = existing.entry.item_count.saturating_add(1);
                        existing.entry.target_key = enum_target_key;
                        if nt_status == 0 {
                            existing.entry.hit = true;
                        }
                    } else {
                        let (pname, ppath, ppid, pparent) = proc_cache.resolve(pid);
                        let origin =
                            classify_process_origin(pid, &pname, &ppath, app_dir.as_deref());
                        let entry = EnvAccessLogEntry {
                            id: Uuid::new_v4().to_string(),
                            timestamp,
                            scope,
                            origin,
                            channel: EnvAccessCaptureChannel::KernelEtw,
                            access_kind: EnvAccessKind::Enumerate,
                            target_key: enum_target_key,
                            item_count: 1,
                            process_id: pid,
                            process_name: pname,
                            process_path: ppath,
                            parent_pid: ppid,
                            parent_name: pparent,
                            hit: nt_status == 0,
                            detail: format_etw_status_detail(nt_status, true),
                            is_background_check: false,
                            event_record_id: None,
                        };
                        pending.insert(
                            agg_key,
                            PendingAggregatedEvent {
                                first_seen: now_inst,
                                last_seen: now_inst,
                                entry,
                            },
                        );
                    }
                }
            },
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        // Flush settled aggregated items to SQLite
        if !pending.is_empty() {
            let now_inst = Instant::now();
            let mut ready = Vec::new();
            pending.retain(|_, item| {
                let quiet_enough = now_inst.duration_since(item.last_seen) >= burst_window;
                let held_too_long = now_inst.duration_since(item.first_seen) >= max_hold;
                if quiet_enough || held_too_long {
                    ready.push(item.entry.clone());
                    false
                } else {
                    true
                }
            });

            if !ready.is_empty() {
                if let Ok((_, should_wake)) = storage.record_env_access_logs_with_wake_hint(&ready)
                {
                    if should_wake {
                        bump_env_audit_epoch();
                        if let Some(ref w) = waker {
                            w.wake();
                        }
                    }
                }
            }
        }

        // Periodic 4-second SQLite-only check for cross-process `switchenv-cli use / off` updates
        // (avoids opening SACL-instrumented registry keys unless `EnvWatchFilter` actually changed).
        if !paused.load(Ordering::Relaxed) && last_watch_refresh.elapsed() >= Duration::from_secs(4)
        {
            last_watch_refresh = Instant::now();
            let latest_filter = storage.load_env_watch_filter();
            let changed = watch_state
                .read()
                .map(|s| s.filter != latest_filter)
                .unwrap_or(true);
            if changed {
                let fresh = LiveWatchSnapshot::from_filter(latest_filter);
                if let Ok(mut guard) = watch_state.write() {
                    *guard = fresh;
                }
            }
        }

        // Periodic 15-second Security Event 4663 fallback poll ONLY if Live Kernel ETW failed to start
        let live_etw_since = *etw_active_since.lock().unwrap();
        if sacl_enabled
            && live_etw_since.is_none()
            && !paused.load(Ordering::Relaxed)
            && last_offline_poll.elapsed() >= Duration::from_secs(15)
        {
            last_offline_poll = Instant::now();
            if let Ok(cnt) = sync_offline_security_4663_logs(
                &storage,
                preferred_user_sid.as_deref(),
                live_etw_since,
            ) {
                if cnt > 0 {
                    status.lock().unwrap().last_offline_sync_count += cnt;
                    bump_env_audit_epoch();
                    if let Some(ref w) = waker {
                        w.wake();
                    }
                }
            }
        }
    }

    // Final flush & Security 4663 high-water cursor advance on shutdown so online-period 4663 events
    // are marked consumed before SwitchEnv goes offline.
    if !pending.is_empty() {
        let remaining: Vec<EnvAccessLogEntry> = pending.into_values().map(|v| v.entry).collect();
        let _ = storage.record_env_access_logs(&remaining);
    }
    if sacl_enabled {
        let live_since = *etw_active_since.lock().unwrap();
        if live_since.is_some() {
            let _ = sync_offline_security_4663_logs(
                &storage,
                preferred_user_sid.as_deref(),
                live_since,
            );
        }
    }
}

fn format_etw_status_detail(nt_status: u32, is_enum: bool) -> String {
    if is_enum {
        return tr(
            "内核 ETW 枚举注册表键值 (NtEnumerateValueKey)",
            "Kernel ETW registry value enumeration (NtEnumerateValueKey)",
        )
        .to_string();
    }
    match nt_status {
        0 => tr(
            "内核 ETW 查询命中 (STATUS_SUCCESS 0x0)",
            "Kernel ETW query hit (STATUS_SUCCESS 0x0)",
        )
        .to_string(),
        0xC000_0034 => tr(
            "内核 ETW 查询未设置键 (STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034)",
            "Kernel ETW key not found (STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034)",
        )
        .to_string(),
        other => {
            if is_en() {
                format!("Kernel ETW NtQueryValueKey (NTSTATUS 0x{:08X})", other)
            } else {
                format!("内核 ETW NtQueryValueKey（状态码 0x{:08X}）", other)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_env_registry_paths_strictly() {
        let sid = "S-1-5-21-111-222-333-1001";
        assert_eq!(
            classify_env_registry_path(
                r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Session Manager\Environment",
                Some(sid)
            ),
            Some(EnvScope::System)
        );
        assert_eq!(
            classify_env_registry_path(
                r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\",
                Some(sid)
            ),
            Some(EnvScope::System)
        );
        // Must not match subkeys or unrelated keys
        assert_eq!(
            classify_env_registry_path(
                r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Session Manager\Environment\SubKey",
                Some(sid)
            ),
            None
        );
        assert_eq!(
            classify_env_registry_path(
                &format!(r"\REGISTRY\USER\{}\Environment", sid),
                Some(sid)
            ),
            Some(EnvScope::User)
        );
        assert_eq!(
            classify_env_registry_path(
                &format!(r"\REGISTRY\USER\{}_Classes\Environment", sid),
                Some(sid)
            ),
            None
        );
    }

    #[test]
    fn parse_security_4663_xml_filters_read_mask_and_extracts_metadata() {
        let sid = "S-1-5-21-111-222-333-1001";
        let sample_xml = format!(
            r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/>
    <EventID>4663</EventID>
    <Version>1</Version>
    <EventRecordID>98765</EventRecordID>
    <TimeCreated SystemTime='2026-12-18T17:05:12.3456789Z'/>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name='SubjectUserName'>liwenjian</Data>
    <Data Name='ObjectServer'>Security</Data>
    <Data Name='ObjectType'>Key</Data>
    <Data Name='ObjectName'>\REGISTRY\USER\{}\Environment</Data>
    <Data Name='AccessMask'>0x1</Data>
    <Data Name='ProcessId'>0x47f4</Data>
    <Data Name='ProcessName'>C:\Python312\python.exe</Data>
  </EventData>
</Event>"#,
            sid
        );

        let (rec_id, parsed) = parse_security_4663_xml(&sample_xml, Some(sid), None);
        assert_eq!(rec_id, Some(98765));
        let entry = parsed.expect("should parse 4663 read event");
        assert_eq!(entry.scope, EnvScope::User);
        assert_eq!(entry.origin, EnvAccessOrigin::External);
        assert_eq!(entry.channel, EnvAccessCaptureChannel::OfflineSacl);
        assert_eq!(entry.process_id, 0x47f4);
        assert_eq!(entry.process_name, "python.exe");
        assert_eq!(entry.process_path, r"C:\Python312\python.exe");
        assert_eq!(entry.event_record_id, Some(98765));

        // Write-only event (AccessMask 0x2 = KEY_SET_VALUE) must be ignored by read audit
        let write_only_xml = sample_xml.replace("<Data Name='AccessMask'>0x1</Data>", "<Data Name='AccessMask'>0x2</Data>");
        let (rec_id2, parsed2) = parse_security_4663_xml(&write_only_xml, Some(sid), None);
        assert_eq!(rec_id2, Some(98765));
        assert!(parsed2.is_none());
    }

    #[test]
    fn sddl_injection_and_removal_are_lossless() {
        let injected = inject_audit_ace_into_sddl("");
        assert_eq!(injected, "S:(AU;SA;0x1;;;WD)");
        assert_eq!(remove_injected_ace_from_sddl(&injected), "S:");

        let existing = "S:AI(AU;FA;KA;;;WD)";
        let merged = inject_audit_ace_into_sddl(existing);
        assert_eq!(merged, "S:AI(AU;SA;0x1;;;WD)(AU;FA;KA;;;WD)");
        assert_eq!(remove_injected_ace_from_sddl(&merged), existing);
    }
}
