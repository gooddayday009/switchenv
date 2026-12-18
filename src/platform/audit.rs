use crate::core::engine::{BroadcastResult, EngineError, EnvStore};
use crate::core::model::{
    BaselineValue, EnvAccessCaptureChannel, EnvAccessKind, EnvAccessLogEntry, EnvAccessOrigin,
    EnvScope, EnvWatchFilter, RegistryValue,
};
use crate::i18n::is_en;
use crate::storage::Storage;
use chrono::Utc;
use cpui::Waker;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

static ENV_AUDIT_LOG_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn bump_env_audit_epoch() {
    ENV_AUDIT_LOG_EPOCH.fetch_add(1, Ordering::AcqRel);
}

pub fn env_audit_epoch() -> u64 {
    ENV_AUDIT_LOG_EPOCH.load(Ordering::Acquire)
}

#[derive(Debug, Clone)]
pub struct SelfProcessMeta {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
}

pub fn current_self_process_meta() -> &'static SelfProcessMeta {
    static META: OnceLock<SelfProcessMeta> = OnceLock::new();
    META.get_or_init(|| {
        let pid = std::process::id();
        let exe_path = std::env::current_exe().ok();
        let path = exe_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "switchenv.exe".to_string());
        let name = exe_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "switchenv.exe".to_string());

        let (parent_pid, parent_name) = query_parent_process_info(pid);
        SelfProcessMeta {
            pid,
            name,
            path,
            parent_pid,
            parent_name,
        }
    })
}

#[cfg(windows)]
pub fn query_parent_process_info(target_pid: u32) -> (Option<u32>, Option<String>) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return (None, None);
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut names_by_pid: BTreeMap<u32, String> = BTreeMap::new();
        let mut found_ppid: Option<u32> = None;

        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
                names_by_pid.insert(entry.th32ProcessID, exe);
                if entry.th32ProcessID == target_pid && entry.th32ParentProcessID != 0 {
                    found_ppid = Some(entry.th32ParentProcessID);
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        let pname = found_ppid.and_then(|ppid| names_by_pid.remove(&ppid));
        (found_ppid, pname)
    }
}

#[cfg(not(windows))]
pub fn query_parent_process_info(_target_pid: u32) -> (Option<u32>, Option<String>) {
    (None, None)
}

#[derive(Default)]
struct ScopeReadBucket {
    /// Variable key -> whether the read hit a non-missing value.
    single_keys: BTreeMap<String, bool>,
    /// `Some((total_count, all_read_key_names))`
    enumerated: Option<(u32, Vec<String>)>,
    /// `Some((total_count, all_read_key_names))`
    env_block: Option<(u32, Vec<String>)>,
}

#[derive(Default)]
struct BatchAccumulator {
    user: ScopeReadBucket,
    system: ScopeReadBucket,
    flushed: bool,
}

/// Decorator around `EnvStore` that records metadata-only self-read audit entries
/// (GUI operations and `switchenv-cli` invocations) into SQLite without ever storing values.
pub struct AuditedEnvStore<'a> {
    inner: &'a dyn EnvStore,
    storage: &'a Storage,
    origin: EnvAccessOrigin,
    context_detail: String,
    is_background_check: bool,
    waker: Option<Waker>,
    initial_active_keys_folded: BTreeSet<String>,
    acc: Mutex<BatchAccumulator>,
}

impl<'a> AuditedEnvStore<'a> {
    pub fn for_gui(
        inner: &'a dyn EnvStore,
        storage: &'a Storage,
        context_detail: impl Into<String>,
        is_background_check: bool,
        waker: Option<Waker>,
    ) -> Self {
        let initial_active_keys_folded = storage.load_env_watch_filter().active_profile_keys_folded;
        Self {
            inner,
            storage,
            origin: EnvAccessOrigin::SelfGui,
            context_detail: context_detail.into(),
            is_background_check,
            waker,
            initial_active_keys_folded,
            acc: Mutex::new(BatchAccumulator::default()),
        }
    }

    pub fn for_cli(
        inner: &'a dyn EnvStore,
        storage: &'a Storage,
        context_detail: impl Into<String>,
    ) -> Self {
        let initial_active_keys_folded = storage.load_env_watch_filter().active_profile_keys_folded;
        Self {
            inner,
            storage,
            origin: EnvAccessOrigin::SelfCli,
            context_detail: context_detail.into(),
            is_background_check: false,
            waker: None,
            initial_active_keys_folded,
            acc: Mutex::new(BatchAccumulator::default()),
        }
    }

    pub fn flush(&self) {
        let mut guard = self.acc.lock().unwrap();
        if guard.flushed {
            return;
        }
        guard.flushed = true;

        // Union pre-operation and post-operation active profile keys so both `use` (activating)
        // and `off` (deactivating) match the profile's keys when `watch_active_profile` is enabled.
        let mut filter = self.storage.load_env_watch_filter();
        if filter.watch_active_profile {
            filter
                .active_profile_keys_folded
                .extend(self.initial_active_keys_folded.iter().cloned());
        }

        let proc_meta = current_self_process_meta();
        let now = Utc::now();
        let mut entries = Vec::new();

        Self::drain_bucket(
            &guard.system,
            EnvScope::System,
            &filter,
            self.origin,
            &self.context_detail,
            self.is_background_check,
            proc_meta,
            now,
            &mut entries,
        );
        Self::drain_bucket(
            &guard.user,
            EnvScope::User,
            &filter,
            self.origin,
            &self.context_detail,
            self.is_background_check,
            proc_meta,
            now,
            &mut entries,
        );
        drop(guard);

        if entries.is_empty() {
            return;
        }

        if let Ok(inserted) = self.storage.record_env_access_logs(&entries) {
            if inserted > 0 && !self.is_background_check {
                bump_env_audit_epoch();
                if let Some(ref w) = self.waker {
                    w.wake();
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_bucket(
        bucket: &ScopeReadBucket,
        scope: EnvScope,
        filter: &EnvWatchFilter,
        origin: EnvAccessOrigin,
        context_detail: &str,
        is_background_check: bool,
        proc_meta: &SelfProcessMeta,
        now: chrono::DateTime<Utc>,
        out: &mut Vec<EnvAccessLogEntry>,
    ) {
        if let Some((count, ref raw_keys)) = bucket.env_block {
            // Effective env block merges System & User scopes
            let matched_opt = if !filter.filter_enabled {
                Some(Vec::new())
            } else {
                let mut matched: Vec<String> = raw_keys
                    .iter()
                    .filter(|k| {
                        filter.matches_key(EnvScope::User, k)
                            || filter.matches_key(EnvScope::System, k)
                    })
                    .cloned()
                    .collect();
                matched.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
                matched.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
                if matched.is_empty() {
                    None
                } else {
                    Some(matched)
                }
            };

            if let Some(matched) = matched_opt {
                let (target_key, item_count) = filter.format_wildcard_target(
                    &matched,
                    "* (CreateEnvironmentBlock)",
                    count.max(1),
                );
                out.push(EnvAccessLogEntry {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now,
                    scope,
                    origin,
                    channel: EnvAccessCaptureChannel::SelfHook,
                    access_kind: EnvAccessKind::EnvBlock,
                    target_key,
                    item_count,
                    process_id: proc_meta.pid,
                    process_name: proc_meta.name.clone(),
                    process_path: proc_meta.path.clone(),
                    parent_pid: proc_meta.parent_pid,
                    parent_name: proc_meta.parent_name.clone(),
                    hit: true,
                    detail: context_detail.to_string(),
                    is_background_check,
                    event_record_id: None,
                });
            }
        }

        if let Some((count, ref raw_keys)) = bucket.enumerated {
            if let Some(matched) =
                filter.match_enumerated_keys(scope, raw_keys.iter().map(|s| s.as_str()))
            {
                let (target_key, item_count) =
                    filter.format_wildcard_target(&matched, "*", count.max(1));
                out.push(EnvAccessLogEntry {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now,
                    scope,
                    origin,
                    channel: EnvAccessCaptureChannel::SelfHook,
                    access_kind: EnvAccessKind::Enumerate,
                    target_key,
                    item_count,
                    process_id: proc_meta.pid,
                    process_name: proc_meta.name.clone(),
                    process_path: proc_meta.path.clone(),
                    parent_pid: proc_meta.parent_pid,
                    parent_name: proc_meta.parent_name.clone(),
                    hit: count > 0,
                    detail: context_detail.to_string(),
                    is_background_check,
                    event_record_id: None,
                });
            }
        } else if !bucket.single_keys.is_empty() {
            let mut matched_keys = Vec::new();
            let mut any_hit = false;
            for (k, hit) in &bucket.single_keys {
                if filter.matches_key(scope, k) {
                    matched_keys.push(k.as_str());
                    if *hit {
                        any_hit = true;
                    }
                }
            }
            if !matched_keys.is_empty() {
                let total = matched_keys.len();
                let preview: Vec<&str> = matched_keys.iter().take(4).copied().collect();
                let target_key = if total <= 4 {
                    preview.join(", ")
                } else {
                    format!("{} (+{})", preview.join(", "), total - 4)
                };
                out.push(EnvAccessLogEntry {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now,
                    scope,
                    origin,
                    channel: EnvAccessCaptureChannel::SelfHook,
                    access_kind: EnvAccessKind::SingleKey,
                    target_key,
                    item_count: total as u32,
                    process_id: proc_meta.pid,
                    process_name: proc_meta.name.clone(),
                    process_path: proc_meta.path.clone(),
                    parent_pid: proc_meta.parent_pid,
                    parent_name: proc_meta.parent_name.clone(),
                    hit: any_hit,
                    detail: context_detail.to_string(),
                    is_background_check,
                    event_record_id: None,
                });
            }
        }
    }
}

impl Drop for AuditedEnvStore<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

impl EnvStore for AuditedEnvStore<'_> {
    fn read_user_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
        let res = self.inner.read_user_value(key);
        if let Ok(ref val) = res {
            let mut g = self.acc.lock().unwrap();
            let hit = !val.is_missing();
            g.user
                .single_keys
                .entry(key.to_string())
                .and_modify(|h| *h |= hit)
                .or_insert(hit);
        }
        res
    }

    fn read_system_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
        let res = self.inner.read_system_value(key);
        if let Ok(ref val) = res {
            let mut g = self.acc.lock().unwrap();
            let hit = !val.is_missing();
            g.system
                .single_keys
                .entry(key.to_string())
                .and_modify(|h| *h |= hit)
                .or_insert(hit);
        }
        res
    }

    fn list_user_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        let res = self.inner.list_user_values();
        if let Ok(ref map) = res {
            let mut g = self.acc.lock().unwrap();
            let keys: Vec<String> = map.values().map(|v| v.name.clone()).collect();
            g.user.enumerated = Some((map.len() as u32, keys));
        }
        res
    }

    fn list_system_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        let res = self.inner.list_system_values();
        if let Ok(ref map) = res {
            let mut g = self.acc.lock().unwrap();
            let keys: Vec<String> = map.values().map(|v| v.name.clone()).collect();
            g.system.enumerated = Some((map.len() as u32, keys));
        }
        res
    }

    fn write_user_value(&self, value: &RegistryValue) -> Result<(), EngineError> {
        self.inner.write_user_value(value)
    }

    fn delete_user_value(&self, key: &str) -> Result<(), EngineError> {
        self.inner.delete_user_value(key)
    }

    fn write_system_value(&self, value: &RegistryValue) -> Result<(), EngineError> {
        self.inner.write_system_value(value)
    }

    fn delete_system_value(&self, key: &str) -> Result<(), EngineError> {
        self.inner.delete_system_value(key)
    }

    fn broadcast_setting_change(&self) -> BroadcastResult {
        self.inner.broadcast_setting_change()
    }

    fn read_effective_env_block(&self) -> Result<BTreeMap<String, String>, EngineError> {
        let res = self.inner.read_effective_env_block();
        if let Ok(ref map) = res {
            let mut g = self.acc.lock().unwrap();
            let keys: Vec<String> = map.keys().cloned().collect();
            g.user.env_block = Some((map.len() as u32, keys));
        }
        res
    }
}

/// Record a self-read event when SwitchEnv spawns a verification PowerShell terminal
/// via `CreateEnvironmentBlock(bInherit=FALSE)`.
pub fn record_verification_terminal_env_read(
    storage: &Storage,
    active_profile: Option<&str>,
    hit: bool,
    waker: Option<&Waker>,
) {
    let filter = storage.load_env_watch_filter();
    let (target_key, item_count) = if filter.filter_enabled {
        #[cfg(windows)]
        let matched = {
            use crate::platform::windows::list_env_registry_key_names;
            let sys_keys = list_env_registry_key_names(EnvScope::System);
            let usr_keys = list_env_registry_key_names(EnvScope::User);
            let mut m = Vec::new();
            if let Some(ms) = filter.match_enumerated_keys(
                EnvScope::System,
                sys_keys.iter().map(|s| s.as_str()),
            ) {
                m.extend(ms);
            }
            if let Some(mu) = filter.match_enumerated_keys(
                EnvScope::User,
                usr_keys.iter().map(|s| s.as_str()),
            ) {
                m.extend(mu);
            }
            m.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
            m.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            m
        };
        #[cfg(not(windows))]
        let matched: Vec<String> = Vec::new();

        if matched.is_empty() {
            return;
        }
        filter.format_wildcard_target(&matched, "* (CreateEnvironmentBlock)", 1)
    } else {
        ("* (CreateEnvironmentBlock)".to_string(), 1)
    };

    let proc_meta = current_self_process_meta();
    let detail = match active_profile {
        Some(name) => {
            if is_en() {
                format!("Launch Verification Terminal (Profile: {})", name)
            } else {
                format!("启动验证终端（当前方案：{}）", name)
            }
        }
        None => {
            if is_en() {
                "Launch Verification Terminal (No Active Profile)".to_string()
            } else {
                "启动验证终端（未启用方案）".to_string()
            }
        }
    };
    let entry = EnvAccessLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        scope: EnvScope::User,
        origin: EnvAccessOrigin::SelfTerminal,
        channel: EnvAccessCaptureChannel::SelfHook,
        access_kind: EnvAccessKind::EnvBlock,
        target_key,
        item_count,
        process_id: proc_meta.pid,
        process_name: proc_meta.name.clone(),
        process_path: proc_meta.path.clone(),
        parent_pid: proc_meta.parent_pid,
        parent_name: proc_meta.parent_name.clone(),
        hit,
        detail,
        is_background_check: false,
        event_record_id: None,
    };
    if let Ok(inserted) = storage.record_env_access_logs(&[entry]) {
        if inserted > 0 {
            bump_env_audit_epoch();
            if let Some(w) = waker {
                w.wake();
            }
        }
    }
}
