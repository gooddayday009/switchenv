use crate::i18n::{is_en, tr, Language};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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

/// Registry scope matched by a custom environment audit watch rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EnvRuleScope {
    #[default]
    Both,
    System,
    User,
}

impl EnvRuleScope {
    pub fn matches_scope(self, scope: EnvScope) -> bool {
        match self {
            EnvRuleScope::Both => true,
            EnvRuleScope::System => scope == EnvScope::System,
            EnvRuleScope::User => scope == EnvScope::User,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            EnvRuleScope::Both => tr("系统和用户级", "System & User"),
            EnvRuleScope::System => tr("仅系统级 (HKLM)", "System Only (HKLM)"),
            EnvRuleScope::User => tr("仅用户级 (HKCU)", "User Only (HKCU)"),
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            EnvRuleScope::Both => tr("系统+用户", "Sys+User"),
            EnvRuleScope::System => tr("仅系统级", "System"),
            EnvRuleScope::User => tr("仅用户级", "User"),
        }
    }
}

/// Case-insensitive string matching operator for environment variable key watch rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EnvKeyMatchMode {
    #[default]
    Contains,
    StartsWith,
    EndsWith,
    Exact,
}

impl EnvKeyMatchMode {
    pub fn label(self) -> &'static str {
        match self {
            EnvKeyMatchMode::Contains => tr("包含", "Contains"),
            EnvKeyMatchMode::StartsWith => tr("开头为", "Starts With"),
            EnvKeyMatchMode::EndsWith => tr("结尾为", "Ends With"),
            EnvKeyMatchMode::Exact => tr("精确等于", "Exact Match"),
        }
    }

    pub fn matches(self, key: &str, pattern: &str) -> bool {
        let k = key.trim();
        let p = pattern.trim();
        if k.is_empty() || p.is_empty() {
            return false;
        }
        // Zero-allocation ASCII fast path for hot kernel ETW trace events
        if k.is_ascii() && p.is_ascii() {
            let kb = k.as_bytes();
            let pb = p.as_bytes();
            return match self {
                EnvKeyMatchMode::Exact => k.eq_ignore_ascii_case(p),
                EnvKeyMatchMode::StartsWith => {
                    kb.len() >= pb.len() && kb[..pb.len()].eq_ignore_ascii_case(pb)
                }
                EnvKeyMatchMode::EndsWith => {
                    kb.len() >= pb.len() && kb[kb.len() - pb.len()..].eq_ignore_ascii_case(pb)
                }
                EnvKeyMatchMode::Contains => {
                    pb.len() <= kb.len() && kb.windows(pb.len()).any(|w| w.eq_ignore_ascii_case(pb))
                }
            };
        }
        let kl = k.to_lowercase();
        let pl = p.to_lowercase();
        match self {
            EnvKeyMatchMode::Contains => kl.contains(&pl),
            EnvKeyMatchMode::StartsWith => kl.starts_with(&pl),
            EnvKeyMatchMode::EndsWith => kl.ends_with(&pl),
            EnvKeyMatchMode::Exact => kl == pl,
        }
    }
}

/// User-configurable key watch rule for Env Read Audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvAuditWatchRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub scope: EnvRuleScope,
    #[serde(default)]
    pub mode: EnvKeyMatchMode,
    pub pattern: String,
}

impl EnvAuditWatchRule {
    pub fn new(
        id: impl Into<String>,
        scope: EnvRuleScope,
        mode: EnvKeyMatchMode,
        pattern: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            enabled: true,
            scope,
            mode,
            pattern: pattern.into(),
        }
    }

    pub fn matches(&self, scope: EnvScope, key: &str) -> bool {
        self.enabled && self.scope.matches_scope(scope) && self.mode.matches(key, &self.pattern)
    }
}

/// Default built-in key watch rules: monitor System & User keys containing `key` or `aliyun`.
pub fn default_env_audit_watch_rules() -> Vec<EnvAuditWatchRule> {
    vec![
        EnvAuditWatchRule::new(
            "builtin-contains-key",
            EnvRuleScope::Both,
            EnvKeyMatchMode::Contains,
            "key",
        ),
        EnvAuditWatchRule::new(
            "builtin-contains-aliyun",
            EnvRuleScope::Both,
            EnvKeyMatchMode::Contains,
            "aliyun",
        ),
    ]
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
    #[serde(default = "default_true")]
    pub env_audit_filter_enabled: bool,
    #[serde(default = "default_true")]
    pub env_audit_watch_active_profile: bool,
    #[serde(default = "default_env_audit_watch_rules")]
    pub env_audit_rules: Vec<EnvAuditWatchRule>,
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
            env_audit_filter_enabled: true,
            env_audit_watch_active_profile: true,
            env_audit_rules: default_env_audit_watch_rules(),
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
    pub filter_enabled: bool,
    pub watch_active_profile: bool,
    pub watch_rules: Vec<EnvAuditWatchRule>,
    pub active_profile_keys: Vec<String>,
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
            filter_enabled: true,
            watch_active_profile: true,
            watch_rules: default_env_audit_watch_rules(),
            active_profile_keys: Vec::new(),
            last_security_record_id: 0,
            sacl_configured_by_app: false,
            prev_audit_registry_flags: None,
            prev_user_sacl_sddl: None,
            prev_system_sacl_sddl: None,
        }
    }
}

/// Ready-to-evaluate key watch filter shared across Live ETW, Offline SACL 4663, and In-App/CLI `AuditedEnvStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvWatchFilter {
    pub filter_enabled: bool,
    pub watch_active_profile: bool,
    pub rules: Vec<EnvAuditWatchRule>,
    pub active_profile_keys_folded: BTreeSet<String>,
}

impl Default for EnvWatchFilter {
    fn default() -> Self {
        Self::from_meta(&EnvAuditPersistedMeta::default())
    }
}

impl EnvWatchFilter {
    pub fn from_meta(meta: &EnvAuditPersistedMeta) -> Self {
        let active_profile_keys_folded = meta
            .active_profile_keys
            .iter()
            .map(|k| fold_env_key_for_set(k))
            .filter(|k| !k.is_empty())
            .collect();
        Self {
            filter_enabled: meta.filter_enabled,
            watch_active_profile: meta.watch_active_profile,
            rules: meta.watch_rules.clone(),
            active_profile_keys_folded,
        }
    }

    /// Check whether a single environment variable key read in `scope` should be recorded.
    pub fn matches_key(&self, scope: EnvScope, key: &str) -> bool {
        if !self.filter_enabled {
            return true;
        }
        let trimmed = key.trim();
        if trimmed.is_empty() || trimmed == "(Default)" {
            return false;
        }
        if self.rules.iter().any(|r| r.matches(scope, trimmed)) {
            return true;
        }
        if self.watch_active_profile && !self.active_profile_keys_folded.is_empty() {
            if self
                .active_profile_keys_folded
                .contains(&fold_env_key_for_set(trimmed))
            {
                return true;
            }
        }
        false
    }

    /// Evaluate a full-key enumeration / block read against the existing variable names in `scope`.
    /// - Returns `None` when `filter_enabled == true` and 0 existing keys in `scope` match (drop noise).
    /// - Returns `Some(vec![])` when `filter_enabled == false` (record wildcard `*` unconditionally).
    /// - Returns `Some(matched_keys)` when `filter_enabled == true` and >= 1 existing keys match.
    pub fn match_enumerated_keys<'a, I>(&self, scope: EnvScope, existing_keys: I) -> Option<Vec<String>>
    where
        I: IntoIterator<Item = &'a str>,
    {
        if !self.filter_enabled {
            return Some(Vec::new());
        }
        let mut seen = BTreeSet::new();
        let mut matched = Vec::new();
        for k in existing_keys {
            let trimmed = k.trim();
            if self.matches_key(scope, trimmed) && seen.insert(fold_env_key_for_set(trimmed)) {
                matched.push(trimmed.to_string());
            }
        }
        matched.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
        if matched.is_empty() {
            None
        } else {
            Some(matched)
        }
    }

    /// Format target key label for an `Enumerate` / `EnvBlock` / `RegistryAudit` entry.
    pub fn format_wildcard_target(
        &self,
        matched_keys: &[String],
        wildcard_label: &str,
        fallback_count: u32,
    ) -> (String, u32) {
        if !self.filter_enabled || matched_keys.is_empty() {
            return (wildcard_label.to_string(), fallback_count.max(1));
        }
        let total = matched_keys.len();
        let preview: Vec<&str> = matched_keys.iter().take(4).map(|s| s.as_str()).collect();
        let list_str = if total <= 4 {
            preview.join(", ")
        } else {
            format!("{} (+{})", preview.join(", "), total - 4)
        };
        (format!("{} [{}]", wildcard_label, list_str), total as u32)
    }
}

fn fold_env_key_for_set(key: &str) -> String {
    let t = key.trim();
    if t.is_ascii() {
        t.to_ascii_uppercase()
    } else {
        t.to_uppercase()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_watch_filter_matches_key_aliyun_and_active_profile() {
        let mut meta = EnvAuditPersistedMeta::default();
        meta.active_profile_keys = vec!["API_BASE_URL".to_string(), "REDIS_HOST".to_string()];
        let filter = EnvWatchFilter::from_meta(&meta);

        // Built-in default rules: contains "key" and contains "aliyun" on Both scopes
        assert!(filter.matches_key(EnvScope::System, "OPENAI_API_KEY"));
        assert!(filter.matches_key(EnvScope::User, "ssh_private_key_path"));
        assert!(filter.matches_key(EnvScope::System, "ALIYUN_REGION"));
        assert!(filter.matches_key(EnvScope::User, "aliyun_oss_bucket"));

        // Active profile keys (watch_active_profile defaults to true)
        assert!(filter.matches_key(EnvScope::User, "API_BASE_URL"));
        assert!(filter.matches_key(EnvScope::System, "api_base_url"));
        assert!(filter.matches_key(EnvScope::User, "REDIS_HOST"));

        // Unmatched OS noise keys must be rejected
        assert!(!filter.matches_key(EnvScope::System, "TEMP"));
        assert!(!filter.matches_key(EnvScope::System, "PROCESSOR_ARCHITECTURE"));
        assert!(!filter.matches_key(EnvScope::User, "(Default)"));

        // Turning off watch_active_profile stops matching non-rule profile keys
        meta.watch_active_profile = false;
        let filter_no_prof = EnvWatchFilter::from_meta(&meta);
        assert!(!filter_no_prof.matches_key(EnvScope::User, "API_BASE_URL"));
        assert!(filter_no_prof.matches_key(EnvScope::User, "OPENAI_API_KEY"));
    }

    #[test]
    fn custom_match_modes_and_scopes_work_case_insensitively() {
        let mut meta = EnvAuditPersistedMeta::default();
        meta.watch_active_profile = false;
        meta.watch_rules = vec![
            EnvAuditWatchRule::new(
                "r1",
                EnvRuleScope::User,
                EnvKeyMatchMode::StartsWith,
                "AWS_",
            ),
            EnvAuditWatchRule::new(
                "r2",
                EnvRuleScope::System,
                EnvKeyMatchMode::EndsWith,
                "_TOKEN",
            ),
            EnvAuditWatchRule::new(
                "r3",
                EnvRuleScope::Both,
                EnvKeyMatchMode::Exact,
                "DATABASE_URL",
            ),
        ];
        let filter = EnvWatchFilter::from_meta(&meta);

        assert!(filter.matches_key(EnvScope::User, "aws_secret"));
        assert!(!filter.matches_key(EnvScope::System, "aws_secret"));

        assert!(filter.matches_key(EnvScope::System, "github_token"));
        assert!(!filter.matches_key(EnvScope::User, "github_token"));

        assert!(filter.matches_key(EnvScope::User, "database_url"));
        assert!(filter.matches_key(EnvScope::System, "DATABASE_URL"));
        assert!(!filter.matches_key(EnvScope::User, "MY_DATABASE_URL"));
    }

    #[test]
    fn enumeration_matching_drops_scopes_without_watched_keys() {
        let meta = EnvAuditPersistedMeta::default();
        let filter = EnvWatchFilter::from_meta(&meta);

        // Standard HKLM keys with no watched variables -> None (filtered out)
        assert_eq!(
            filter.match_enumerated_keys(EnvScope::System, ["OS", "Path", "TEMP", "windir"]),
            None
        );

        // HKCU keys containing watched variables -> Some(matched)
        let matched = filter
            .match_enumerated_keys(
                EnvScope::User,
                ["TEMP", "ALIYUN_AK", "Path", "OpenAI_Api_Key"],
            )
            .expect("should match watched keys");
        assert_eq!(matched, vec!["ALIYUN_AK", "OpenAI_Api_Key"]);
        let (label, cnt) = filter.format_wildcard_target(&matched, "*", 10);
        assert_eq!(label, "* [ALIYUN_AK, OpenAI_Api_Key]");
        assert_eq!(cnt, 2);
    }

    #[test]
    fn legacy_settings_json_deserializes_with_default_watch_rules() {
        let legacy_json = r#"{"appearance":"Auto","close_behavior":"Tray"}"#;
        let parsed: AppSettings = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.env_audit_enabled);
        assert!(parsed.env_audit_filter_enabled);
        assert!(parsed.env_audit_watch_active_profile);
        assert_eq!(parsed.env_audit_rules.len(), 2);
        assert_eq!(parsed.env_audit_rules[0].pattern, "key");
        assert_eq!(parsed.env_audit_rules[1].pattern, "aliyun");
    }
}
