use crate::i18n::{is_en, tr, Language};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Target scope for direct environment variable editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EnvScope {
    #[default]
    User,
    System,
}

impl EnvScope {
    pub fn label(self) -> &'static str {
        match self {
            EnvScope::User => tr("用户级", "User"),
            EnvScope::System => tr("系统级", "System"),
        }
    }
}

/// Normalized ASCII uppercase key for case-insensitive Windows env matching.
pub fn normalize_key(key: &str) -> String {
    key.trim().to_ascii_uppercase()
}

pub fn is_path_key(key: &str) -> bool {
    key.trim().eq_ignore_ascii_case("PATH")
}

/// Windows Registry value type for environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegType {
    /// REG_SZ (1)
    Sz,
    /// REG_EXPAND_SZ (2)
    ExpandSz,
    /// Any other unsupported registry type (triggers conflict on target key).
    Other(u32),
}

impl RegType {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            1 => RegType::Sz,
            2 => RegType::ExpandSz,
            other => RegType::Other(other),
        }
    }

    pub fn to_raw(self) -> u32 {
        match self {
            RegType::Sz => 1,
            RegType::ExpandSz => 2,
            RegType::Other(v) => v,
        }
    }

    pub fn is_supported(self) -> bool {
        matches!(self, RegType::Sz | RegType::ExpandSz)
    }

    pub fn label(self) -> &'static str {
        match self {
            RegType::Sz => "REG_SZ",
            RegType::ExpandSz => "REG_EXPAND_SZ",
            RegType::Other(_) => tr("其他类型", "Other Type"),
        }
    }
}

/// Exact representation of a Windows registry environment value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryValue {
    /// Original key name casing in registry.
    pub name: String,
    /// Registry type (REG_SZ / REG_EXPAND_SZ / Other).
    pub reg_type: RegType,
    /// Exact raw bytes from registry (UTF-16LE for string types, preserving empty / trailing NUL).
    pub raw_bytes: Vec<u8>,
}

impl RegistryValue {
    pub fn new_sz(name: impl Into<String>, value: &str) -> Self {
        Self {
            name: name.into(),
            reg_type: RegType::Sz,
            raw_bytes: encode_utf16_nul(value),
        }
    }

    pub fn new_with_type(name: impl Into<String>, reg_type: RegType, value: &str) -> Self {
        Self {
            name: name.into(),
            reg_type,
            raw_bytes: encode_utf16_nul(value),
        }
    }

    /// Decode string value if REG_SZ or REG_EXPAND_SZ.
    pub fn decode_string(&self) -> Option<String> {
        if !self.reg_type.is_supported() {
            return None;
        }
        Some(decode_utf16_nul(&self.raw_bytes))
    }

    pub fn display_value(&self) -> String {
        match self.decode_string() {
            Some(s) if s.is_empty() => tr("(空字符串)", "(empty string)").to_string(),
            Some(s) => s,
            None => {
                if is_en() {
                    format!("<Non-text type: {:?}>", self.reg_type)
                } else {
                    format!("<非文本类型: {:?}>", self.reg_type)
                }
            }
        }
    }
}

/// Encode a Rust string to UTF-16LE bytes with a single trailing NUL (2 bytes).
pub fn encode_utf16_nul(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

/// Decode UTF-16LE bytes (trimming trailing NUL terminators) to a Rust String.
pub fn decode_utf16_nul(raw: &[u8]) -> String {
    let mut units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

/// Baseline or snapshot value of a user environment key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineValue {
    Missing,
    Present(RegistryValue),
}

impl BaselineValue {
    pub fn display(&self) -> String {
        match self {
            BaselineValue::Missing => tr("(未设置)", "(unset)").to_string(),
            BaselineValue::Present(v) => v.display_value(),
        }
    }

    pub fn is_missing(&self) -> bool {
        matches!(self, BaselineValue::Missing)
    }
}

/// Action defined for a single variable in a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VarAction {
    Set { key: String, value: String },
    Unset { key: String },
}

impl VarAction {
    pub fn key(&self) -> &str {
        match self {
            VarAction::Set { key, .. } => key,
            VarAction::Unset { key } => key,
        }
    }

    pub fn normalized_key(&self) -> String {
        normalize_key(self.key())
    }
}

/// A named environment profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub note: String,
    pub revision: u64,
    /// Raw text representation preserving comments, blank lines, and duplicate lines.
    pub raw_text: String,
    /// Ordered list of user Path prepend directories (dedicated Path editor).
    pub path_entries: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A managed key's state while a profile is applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKeyState {
    /// Original display name of the key.
    pub key: String,
    /// Value before SwitchEnv first took over this key.
    pub baseline: BaselineValue,
    /// Value SwitchEnv expects to currently be in HKCU\Environment.
    pub expected: BaselineValue,
}

/// Currently applied profile state persisted in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedState {
    pub profile_id: String,
    pub profile_name: String,
    pub revision: u64,
    /// Map from normalized uppercase key -> ManagedKeyState.
    pub managed_keys: BTreeMap<String, ManagedKeyState>,
    pub applied_at: DateTime<Utc>,
}

/// Confirmation fingerprint enabling tray quick-switch without re-review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationRecord {
    pub profile_id: String,
    pub revision: u64,
    /// Per-key action summary at confirmation time.
    pub actions: BTreeMap<String, VarAction>,
    /// User baselines for keys that would be newly taken over.
    pub user_baselines: BTreeMap<String, BaselineValue>,
    /// System same-name values observed at confirmation time.
    pub system_values: BTreeMap<String, Option<String>>,
    /// Path-specific confirmation binding.
    pub path_entries: Vec<String>,
    pub path_dir_identities: BTreeMap<String, String>,
    pub system_path: Option<String>,
    pub user_path_baseline: BaselineValue,
    pub command_hits_fingerprint: String,
    pub confirmed_at: DateTime<Utc>,
}

/// Single key write intent recorded in PendingRecovery before touching registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteIntent {
    pub normalized_key: String,
    pub display_key: String,
    pub before: BaselineValue,
    pub after: BaselineValue,
    pub attempted: bool,
}

/// Uncommitted switch/deactivate/restore transaction for crash/failure recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRecovery {
    pub id: String,
    pub operation: String,
    pub previous_applied: Option<AppliedState>,
    pub target_applied: Option<AppliedState>,
    pub intents: Vec<WriteIntent>,
    pub created_at: DateTime<Utc>,
    pub last_error: Option<String>,
}

/// Type of history event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HistoryActionKind {
    ProfileEdit,
    ProfileRestore,
    Apply,
    Deactivate,
    ConflictResolve,
    ManualBackup,
    EnvRestore,
    CrashRecovery,
    DirectEdit,
}

impl HistoryActionKind {
    pub fn label(self) -> &'static str {
        match self {
            HistoryActionKind::ProfileEdit => tr("修改方案", "Edit Profile"),
            HistoryActionKind::ProfileRestore => tr("恢复方案内容", "Restore Profile"),
            HistoryActionKind::Apply => tr("应用方案", "Apply Profile"),
            HistoryActionKind::Deactivate => tr("停用方案", "Deactivate Profile"),
            HistoryActionKind::ConflictResolve => {
                tr("冲突停用并保留外部改动", "Resolve Conflict (Keep External)")
            }
            HistoryActionKind::ManualBackup => tr("手动备份", "Manual Backup"),
            HistoryActionKind::EnvRestore => tr("恢复环境备份", "Restore Env Backup"),
            HistoryActionKind::CrashRecovery => tr("异常中断恢复", "Crash Recovery"),
            HistoryActionKind::DirectEdit => tr("直接修改变量", "Direct Env Edit"),
        }
    }
}

/// Backup payload type (encrypted at rest via DPAPI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupPayload {
    ProfileContent {
        profile_id: String,
        profile_name: String,
        revision: u64,
        raw_text: String,
        path_entries: Vec<String>,
    },
    UserEnvSnapshot {
        description: String,
        /// Map from normalized uppercase key -> BaselineValue.
        values: BTreeMap<String, BaselineValue>,
        /// Associated applied state snapshot if any.
        applied_profile_id: Option<String>,
    },
    SystemEnvSnapshot {
        description: String,
        /// Map from normalized uppercase key -> BaselineValue (HKLM system scope).
        values: BTreeMap<String, BaselineValue>,
    },
}

/// Metadata entry for History & Backup list (safe to display without decrypting values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub kind: HistoryActionKind,
    pub summary: String,
    pub success: bool,
    pub error_code: Option<String>,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub backup_id: Option<String>,
    pub backup_kind: Option<BackupKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupKind {
    ProfileContent,
    UserEnvSnapshot,
    SystemEnvSnapshot,
}

/// Appearance setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AppearanceSetting {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Window close button behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CloseBehavior {
    #[default]
    Tray,
    Exit,
}

fn default_true() -> bool {
    true
}

fn default_audit_max_entries() -> usize {
    5000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub appearance: AppearanceSetting,
    pub close_behavior: CloseBehavior,
    #[serde(default)]
    pub language: Option<Language>,
    #[serde(default)]
    pub run_as_admin: bool,
    #[serde(default)]
    pub launch_at_startup: bool,
    #[serde(default)]
    pub cli_enabled: bool,
    #[serde(default = "default_true")]
    pub env_audit_enabled: bool,
    #[serde(default = "default_true")]
    pub env_audit_sacl_offline: bool,
    #[serde(default = "default_true")]
    pub env_audit_fold_self_check: bool,
    #[serde(default = "default_audit_max_entries")]
    pub env_audit_max_entries: usize,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            appearance: AppearanceSetting::default(),
            close_behavior: CloseBehavior::default(),
            language: None,
            run_as_admin: false,
            launch_at_startup: false,
            cli_enabled: false,
            env_audit_enabled: true,
            env_audit_sacl_offline: true,
            env_audit_fold_self_check: true,
            env_audit_max_entries: default_audit_max_entries(),
        }
    }
}

impl AppSettings {
    pub fn resolved_language(&self) -> Language {
        self.language.unwrap_or_else(crate::i18n::current_language)
    }

    pub fn normalized_audit_max_entries(&self) -> usize {
        self.env_audit_max_entries.clamp(200, 50_000)
    }
}

/// Who initiated an environment read operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvAccessOrigin {
    External,
    SelfGui,
    SelfCli,
    SelfTerminal,
}

impl EnvAccessOrigin {
    pub fn is_self(self) -> bool {
        !matches!(self, EnvAccessOrigin::External)
    }

    pub fn label(self) -> &'static str {
        match self {
            EnvAccessOrigin::External => tr("外部进程", "External"),
            EnvAccessOrigin::SelfGui => tr("本程序 GUI", "SwitchEnv GUI"),
            EnvAccessOrigin::SelfCli => tr("本程序 CLI", "SwitchEnv CLI"),
            EnvAccessOrigin::SelfTerminal => tr("验证终端", "Verify Terminal"),
        }
    }
}

/// How the environment read event was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvAccessCaptureChannel {
    SelfHook,
    KernelEtw,
    OfflineSacl,
}

impl EnvAccessCaptureChannel {
    pub fn label(self) -> &'static str {
        match self {
            EnvAccessCaptureChannel::SelfHook => tr("应用内记录", "In-App Hook"),
            EnvAccessCaptureChannel::KernelEtw => tr("实时内核 ETW", "Live Kernel ETW"),
            EnvAccessCaptureChannel::OfflineSacl => tr("离线安全审计", "Offline SACL 4663"),
        }
    }
}

/// Granularity / operation kind of an environment read event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvAccessKind {
    SingleKey,
    Enumerate,
    EnvBlock,
    RegistryAudit,
}

impl EnvAccessKind {
    pub fn label(self) -> &'static str {
        match self {
            EnvAccessKind::SingleKey => tr("单键读取", "Query Key"),
            EnvAccessKind::Enumerate => tr("全量枚举", "Enumerate"),
            EnvAccessKind::EnvBlock => tr("环境块构建", "Env Block"),
            EnvAccessKind::RegistryAudit => tr("键级读取审计", "Key Read Audit"),
        }
    }
}

/// Metadata-only audit entry for a System or User environment read event.
/// Never stores any environment variable value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvAccessLogEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub scope: EnvScope,
    pub origin: EnvAccessOrigin,
    pub channel: EnvAccessCaptureChannel,
    pub access_kind: EnvAccessKind,
    /// Accessed variable name(s), or "*" for full enumeration / key-level audit.
    pub target_key: String,
    /// Aggregated read count (e.g., number of enumerated values within a burst).
    pub item_count: u32,
    pub process_id: u32,
    pub process_name: String,
    pub process_path: String,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    /// True if the read succeeded / hit an existing value; false if missing or denied.
    pub hit: bool,
    /// Status code or operation context (never contains secret values).
    pub detail: String,
    /// True if triggered by SwitchEnv's own periodic/snapshot conflict check.
    pub is_background_check: bool,
    /// Optional Windows Security Event Log RecordID for idempotent offline deduplication.
    pub event_record_id: Option<u64>,
}

/// Plaintext persisted runtime metadata for the audit subsystem (usable even while DB secrets are locked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvAuditPersistedMeta {
    pub enabled: bool,
    pub sacl_offline: bool,
    pub fold_self_check: bool,
    pub max_entries: usize,
    pub last_security_record_id: u64,
    pub sacl_configured_by_app: bool,
    pub prev_audit_registry_flags: Option<u32>,
    pub prev_user_sacl_sddl: Option<String>,
    pub prev_system_sacl_sddl: Option<String>,
}

impl Default for EnvAuditPersistedMeta {
    fn default() -> Self {
        Self {
            enabled: true,
            sacl_offline: true,
            fold_self_check: true,
            max_entries: default_audit_max_entries(),
            last_security_record_id: 0,
            sacl_configured_by_app: false,
            prev_audit_registry_flags: None,
            prev_user_sacl_sddl: None,
            prev_system_sacl_sddl: None,
        }
    }
}

/// Live status of the dual-engine environment read audit monitor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvAuditEngineStatus {
    pub enabled: bool,
    pub paused: bool,
    pub is_elevated: bool,
    pub etw_running: bool,
    pub etw_error: Option<String>,
    pub sacl_enabled_setting: bool,
    pub sacl_active: bool,
    pub sacl_error: Option<String>,
    pub last_offline_sync_count: usize,
}

/// Live status of the environment switcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchStatus {
    Inactive,
    Applying,
    Applied { profile_name: String },
    Conflict { count: usize },
    PendingRecovery { message: String },
}

/// Read-only view of an environment entry for "当前应用的 Env" (P0-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvDisplayRow {
    pub key: String,
    pub value: String,
    pub source: String,
    pub reg_type: Option<RegType>,
}

/// External conflict detail for a single managed key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictItem {
    pub normalized_key: String,
    pub key: String,
    pub current: BaselineValue,
    pub expected: BaselineValue,
    pub baseline: BaselineValue,
}

/// Grouped diff item for previewing a switch / deactivate / restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffCategory {
    Add,
    Update,
    Remove,
    Restore,
    PathUpdate,
    PathRestore,
}

impl DiffCategory {
    pub fn label(self) -> &'static str {
        match self {
            DiffCategory::Add => tr("新增用户变量", "Add User Variable"),
            DiffCategory::Update => tr("更新用户变量", "Update User Variable"),
            DiffCategory::Remove => tr("移除用户变量", "Remove User Variable"),
            DiffCategory::Restore => tr("退出接管并恢复原值", "Restore Original Value"),
            DiffCategory::PathUpdate => tr("更新用户 Path", "Update User Path"),
            DiffCategory::PathRestore => tr("恢复原有用户 Path", "Restore Original User Path"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffItem {
    pub normalized_key: String,
    pub key: String,
    pub category: DiffCategory,
    pub before: BaselineValue,
    pub after: BaselineValue,
    pub system_value: Option<String>,
    pub note: Option<String>,
}
