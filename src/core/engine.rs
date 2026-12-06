use crate::core::model::{
    normalize_key, AppliedState, BackupKind, BackupPayload, BaselineValue, ConflictItem,
    ConfirmationRecord, DiffCategory, DiffItem, HistoryActionKind, HistoryEntry, ManagedKeyState,
    PendingRecovery, Profile, RegistryValue, VarAction, WriteIntent,
};
use crate::core::parser::parse_profile_text_with_path;
use crate::core::path::{
    compose_user_path_registry_value, evaluate_path_preview, PathInspector, PathPreview,
    MAX_ENV_VALUE_LEN,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("注册表读取失败（{key}）：{message}")]
    RegistryRead { key: String, message: String },
    #[error("注册表写入失败（{key}）：{message}")]
    RegistryWrite { key: String, message: String },
    #[error("持久化存储错误：{0}")]
    Storage(String),
    #[error("方案语法存在错误：{0}")]
    InvalidProfile(String),
    #[error("存在未完成的异常恢复记录，请先完成恢复")]
    PendingRecoveryActive,
    #[error("预览已过期，环境已被外部修改，请重新审阅差异")]
    StalePreview,
    #[error("存在阻止项：{0}")]
    Blocked(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastResult {
    Sent,
    TimedOut,
    Failed(String),
}

/// Platform interface for reading/writing Windows environment variables.
pub trait EnvStore: Send + Sync {
    fn read_user_value(&self, key: &str) -> Result<BaselineValue, EngineError>;
    fn read_system_value(&self, key: &str) -> Result<BaselineValue, EngineError>;
    fn list_user_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError>;
    fn list_system_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError>;
    fn write_user_value(&self, val: &RegistryValue) -> Result<(), EngineError>;
    fn delete_user_value(&self, key: &str) -> Result<(), EngineError>;
    fn write_system_value(&self, val: &RegistryValue) -> Result<(), EngineError>;
    fn delete_system_value(&self, key: &str) -> Result<(), EngineError>;
    fn broadcast_setting_change(&self) -> BroadcastResult;
    fn read_effective_env_block(&self) -> Result<BTreeMap<String, String>, EngineError>;
}

/// Persistence interface for atomic switch state transitions.
pub trait StateStore: Send + Sync {
    fn load_applied_state(&self) -> Result<Option<AppliedState>, EngineError>;
    fn load_pending_recovery(&self) -> Result<Option<PendingRecovery>, EngineError>;
    fn load_confirmation(&self, profile_id: &str) -> Result<Option<ConfirmationRecord>, EngineError>;
    fn begin_switch_tx(
        &self,
        backup_id: &str,
        backup: &BackupPayload,
        pending: &PendingRecovery,
    ) -> Result<(), EngineError>;
    fn update_pending_recovery(&self, pending: &PendingRecovery) -> Result<(), EngineError>;
    fn commit_switch_tx(
        &self,
        new_applied: Option<&AppliedState>,
        confirmation: Option<&ConfirmationRecord>,
        history: &HistoryEntry,
    ) -> Result<(), EngineError>;
    fn clear_pending_recovery_and_record(
        &self,
        new_applied: Option<&AppliedState>,
        history: &HistoryEntry,
    ) -> Result<(), EngineError>;
}

#[derive(Debug, Clone)]
pub struct SwitchPlan {
    pub target_profile: Option<(String, String, u64)>,
    pub diffs: Vec<DiffItem>,
    pub intents: Vec<WriteIntent>,
    pub previous_applied: Option<AppliedState>,
    pub next_applied: Option<AppliedState>,
    pub confirmation: Option<ConfirmationRecord>,
    pub path_preview: Option<PathPreview>,
    pub blocked_reasons: Vec<String>,
    pub expected_pre_values: BTreeMap<String, BaselineValue>,
    pub expected_system_values: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone)]
pub enum PlanResult {
    Ready(SwitchPlan),
    Conflicts(Vec<ConflictItem>),
}

#[derive(Debug, Clone)]
pub struct ExecuteOutcome {
    pub applied: Option<AppliedState>,
    pub broadcast: BroadcastResult,
    pub rollback_performed: bool,
    pub rollback_conflicts: Vec<ConflictItem>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RecoveryOutcome {
    pub resolved: bool,
    pub applied: Option<AppliedState>,
    pub conflicts: Vec<ConflictItem>,
    pub broadcast: Option<BroadcastResult>,
    pub message: String,
}

/// Check all currently managed keys in `HKCU\Environment` against their expected values.
pub fn detect_conflicts(
    applied: &AppliedState,
    env: &dyn EnvStore,
) -> Result<Vec<ConflictItem>, EngineError> {
    let mut conflicts = Vec::new();
    for (norm, state) in &applied.managed_keys {
        let current = env.read_user_value(&state.key)?;
        if current != state.expected {
            conflicts.push(ConflictItem {
                normalized_key: norm.clone(),
                key: state.key.clone(),
                current,
                expected: state.expected.clone(),
                baseline: state.baseline.clone(),
            });
        }
    }
    Ok(conflicts)
}

/// Build a switch plan to apply `profile` (possibly replacing `current`).
pub fn plan_apply_profile(
    profile: &Profile,
    current: Option<&AppliedState>,
    env: &dyn EnvStore,
    inspector: &dyn PathInspector,
) -> Result<PlanResult, EngineError> {
    // 1. Check conflicts on currently managed keys first.
    if let Some(applied) = current {
        let conflicts = detect_conflicts(applied, env)?;
        if !conflicts.is_empty() {
            return Ok(PlanResult::Conflicts(conflicts));
        }
    }

    // 2. Parse profile actions (supporting PATH=dir1;dir2 synced with path_entries).
    let parsed = parse_profile_text_with_path(&profile.raw_text).map_err(|errs| {
        let msg = errs
            .into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("；");
        EngineError::InvalidProfile(msg)
    })?;
    let effective_path_entries = if !profile.path_entries.is_empty() {
        profile.path_entries.clone()
    } else {
        parsed.path_entries
    };

    let mut action_map: BTreeMap<String, VarAction> = BTreeMap::new();
    for act in parsed.actions {
        action_map.insert(act.normalized_key(), act);
    }

    let mut blocked_reasons = Vec::new();
    let mut diffs = Vec::new();
    let mut intents = Vec::new();
    let mut next_managed: BTreeMap<String, ManagedKeyState> = BTreeMap::new();
    let mut expected_pre_values: BTreeMap<String, BaselineValue> = BTreeMap::new();
    let mut expected_system_values: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut conf_user_baselines: BTreeMap<String, BaselineValue> = BTreeMap::new();

    // 3. Evaluate Path if configured in target profile.
    let sys_path_val = env.read_system_value("Path")?;
    let sys_path_str = match &sys_path_val {
        BaselineValue::Present(v) => v.decode_string(),
        BaselineValue::Missing => None,
    };
    let cur_user_path = env.read_user_value("Path")?;
    let user_path_baseline = current
        .and_then(|a| a.managed_keys.get("PATH"))
        .map(|m| m.baseline.clone())
        .unwrap_or_else(|| cur_user_path.clone());

    let path_preview = if !effective_path_entries.is_empty() {
        let preview = evaluate_path_preview(
            &effective_path_entries,
            sys_path_str.as_deref(),
            &user_path_baseline,
            inspector,
        );
        if preview.has_blocking_errors {
            blocked_reasons.push("用户 Path 配置包含阻止项，请先在「编辑 Path」中修正".to_string());
        }
        Some(preview)
    } else {
        None
    };

    // 4. Union of all keys across current managed keys and target profile actions (+ PATH if involved).
    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    if let Some(applied) = current {
        for k in applied.managed_keys.keys() {
            all_keys.insert(k.clone());
        }
    }
    for k in action_map.keys() {
        all_keys.insert(k.clone());
    }
    if path_preview
        .as_ref()
        .is_some_and(|p| p.composed_user_path.is_some())
    {
        all_keys.insert("PATH".to_string());
    }

    for norm_key in all_keys {
        if norm_key == "PATH" {
            expected_pre_values.insert("PATH".to_string(), cur_user_path.clone());
            expected_system_values.insert("PATH".to_string(), sys_path_str.clone());

            // Reject non-string user Path type
            if let BaselineValue::Present(v) = &cur_user_path {
                if !v.reg_type.is_supported() {
                    blocked_reasons.push(format!(
                        "用户 Path 当前注册表类型为 {:?}，不支持修改，请人工核查",
                        v.reg_type
                    ));
                    continue;
                }
            }

            if let Some(ref preview) = path_preview {
                if let Some(ref composed) = preview.composed_user_path {
                    let target_val =
                        BaselineValue::Present(compose_user_path_registry_value(&user_path_baseline, composed));
                    next_managed.insert(
                        "PATH".to_string(),
                        ManagedKeyState {
                            key: "Path".to_string(),
                            baseline: user_path_baseline.clone(),
                            expected: target_val.clone(),
                        },
                    );
                    if cur_user_path != target_val {
                        diffs.push(DiffItem {
                            normalized_key: "PATH".to_string(),
                            key: "Path".to_string(),
                            category: DiffCategory::PathUpdate,
                            before: cur_user_path.clone(),
                            after: target_val.clone(),
                            system_value: sys_path_str.clone(),
                            note: Some(format!(
                                "前置 {} 个目录，保留原有用户 Path 条目与类型",
                                preview.effective_prepend.len()
                            )),
                        });
                        intents.push(WriteIntent {
                            normalized_key: "PATH".to_string(),
                            display_key: "Path".to_string(),
                            before: cur_user_path.clone(),
                            after: target_val,
                            attempted: false,
                        });
                    }
                    continue;
                }
            }

            // Target profile does NOT have effective Path prepend -> exit management & restore baseline
            if let Some(managed) = current.and_then(|a| a.managed_keys.get("PATH")) {
                if cur_user_path != managed.baseline {
                    diffs.push(DiffItem {
                        normalized_key: "PATH".to_string(),
                        key: managed.key.clone(),
                        category: DiffCategory::PathRestore,
                        before: cur_user_path.clone(),
                        after: managed.baseline.clone(),
                        system_value: sys_path_str.clone(),
                        note: Some("恢复接管前的用户 Path 及原始注册表类型".to_string()),
                    });
                    intents.push(WriteIntent {
                        normalized_key: "PATH".to_string(),
                        display_key: managed.key.clone(),
                        before: cur_user_path.clone(),
                        after: managed.baseline.clone(),
                        attempted: false,
                    });
                }
            }
            continue;
        }

        // Normal variable
        let display_key = action_map
            .get(&norm_key)
            .map(|a| a.key().to_string())
            .or_else(|| {
                current
                    .and_then(|a| a.managed_keys.get(&norm_key))
                    .map(|m| m.key.clone())
            })
            .unwrap_or_else(|| norm_key.clone());

        let cur_user = env.read_user_value(&display_key)?;
        let sys_val = env.read_system_value(&display_key)?;
        let sys_str = match &sys_val {
            BaselineValue::Present(v) => v.decode_string(),
            BaselineValue::Missing => None,
        };

        expected_pre_values.insert(norm_key.clone(), cur_user.clone());
        expected_system_values.insert(norm_key.clone(), sys_str.clone());

        if let Some(action) = action_map.get(&norm_key) {
            // Check unsupported registry type on target key
            if let BaselineValue::Present(v) = &cur_user {
                if !v.reg_type.is_supported() {
                    blocked_reasons.push(format!(
                        "变量 {} 当前注册表类型为 {:?}，不支持修改，已保留原记录",
                        display_key, v.reg_type
                    ));
                    continue;
                }
            }

            // Reuse original baseline if continuously managed, else capture current user value
            let baseline = current
                .and_then(|a| a.managed_keys.get(&norm_key))
                .map(|m| m.baseline.clone())
                .unwrap_or_else(|| cur_user.clone());
            conf_user_baselines.insert(norm_key.clone(), baseline.clone());

            let target_val = match action {
                VarAction::Set { key, value } => {
                    if value.chars().count() > MAX_ENV_VALUE_LEN {
                        blocked_reasons.push(format!(
                            "变量 {} 的值超过 8,191 字符限制（当前 {} 字符）",
                            key,
                            value.chars().count()
                        ));
                        continue;
                    }
                    BaselineValue::Present(RegistryValue::new_sz(key.clone(), value))
                }
                VarAction::Unset { .. } => BaselineValue::Missing,
            };

            next_managed.insert(
                norm_key.clone(),
                ManagedKeyState {
                    key: display_key.clone(),
                    baseline,
                    expected: target_val.clone(),
                },
            );

            if cur_user != target_val {
                let category = match (&cur_user, &target_val) {
                    (BaselineValue::Missing, BaselineValue::Present(_)) => DiffCategory::Add,
                    (BaselineValue::Present(_), BaselineValue::Present(_)) => DiffCategory::Update,
                    (BaselineValue::Present(_), BaselineValue::Missing) => DiffCategory::Remove,
                    (BaselineValue::Missing, BaselineValue::Missing) => continue,
                };
                let note = if sys_str.is_some() {
                    if matches!(target_val, BaselineValue::Missing) {
                        Some("移除用户值后，新进程将回落到同名系统级变量".to_string())
                    } else {
                        Some("存在同名系统级变量；系统值保持不变，用户级值将在新进程中优先".to_string())
                    }
                } else {
                    None
                };
                diffs.push(DiffItem {
                    normalized_key: norm_key.clone(),
                    key: display_key.clone(),
                    category,
                    before: cur_user.clone(),
                    after: target_val.clone(),
                    system_value: sys_str,
                    note,
                });
                intents.push(WriteIntent {
                    normalized_key: norm_key.clone(),
                    display_key,
                    before: cur_user,
                    after: target_val,
                    attempted: false,
                });
            }
        } else if let Some(managed) = current.and_then(|a| a.managed_keys.get(&norm_key)) {
            // Exiting management -> restore baseline
            if cur_user != managed.baseline {
                diffs.push(DiffItem {
                    normalized_key: norm_key.clone(),
                    key: managed.key.clone(),
                    category: DiffCategory::Restore,
                    before: cur_user.clone(),
                    after: managed.baseline.clone(),
                    system_value: sys_str,
                    note: Some("目标方案未配置此键，恢复接管前的用户值".to_string()),
                });
                intents.push(WriteIntent {
                    normalized_key: norm_key.clone(),
                    display_key: managed.key.clone(),
                    before: cur_user,
                    after: managed.baseline.clone(),
                    attempted: false,
                });
            }
        }
    }

    let next_applied = AppliedState {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        revision: profile.revision,
        managed_keys: next_managed,
        applied_at: Utc::now(),
    };

    let confirmation = ConfirmationRecord {
        profile_id: profile.id.clone(),
        revision: profile.revision,
        actions: action_map,
        user_baselines: conf_user_baselines,
        system_values: expected_system_values.clone(),
        path_entries: effective_path_entries,
        path_dir_identities: path_preview
            .as_ref()
            .map(|p| p.dir_identities.clone())
            .unwrap_or_default(),
        system_path: sys_path_str,
        user_path_baseline,
        command_hits_fingerprint: path_preview
            .as_ref()
            .map(|p| p.command_hits_fingerprint())
            .unwrap_or_default(),
        confirmed_at: Utc::now(),
    };

    Ok(PlanResult::Ready(SwitchPlan {
        target_profile: Some((profile.id.clone(), profile.name.clone(), profile.revision)),
        diffs,
        intents,
        previous_applied: current.cloned(),
        next_applied: Some(next_applied),
        confirmation: Some(confirmation),
        path_preview,
        blocked_reasons,
        expected_pre_values,
        expected_system_values,
    }))
}

/// Build a plan to deactivate the currently applied profile and restore all original baselines.
pub fn plan_deactivate(
    current: &AppliedState,
    env: &dyn EnvStore,
) -> Result<PlanResult, EngineError> {
    let conflicts = detect_conflicts(current, env)?;
    if !conflicts.is_empty() {
        return Ok(PlanResult::Conflicts(conflicts));
    }

    let mut diffs = Vec::new();
    let mut intents = Vec::new();
    let mut expected_pre_values = BTreeMap::new();
    let mut expected_system_values = BTreeMap::new();

    for (norm, managed) in &current.managed_keys {
        let cur_user = env.read_user_value(&managed.key)?;
        let sys_val = env.read_system_value(&managed.key)?;
        let sys_str = match &sys_val {
            BaselineValue::Present(v) => v.decode_string(),
            BaselineValue::Missing => None,
        };
        expected_pre_values.insert(norm.clone(), cur_user.clone());
        expected_system_values.insert(norm.clone(), sys_str.clone());

        if cur_user != managed.baseline {
            let category = if norm == "PATH" {
                DiffCategory::PathRestore
            } else {
                DiffCategory::Restore
            };
            diffs.push(DiffItem {
                normalized_key: norm.clone(),
                key: managed.key.clone(),
                category,
                before: cur_user.clone(),
                after: managed.baseline.clone(),
                system_value: sys_str,
                note: Some("恢复首次接管前的用户值".to_string()),
            });
            intents.push(WriteIntent {
                normalized_key: norm.clone(),
                display_key: managed.key.clone(),
                before: cur_user,
                after: managed.baseline.clone(),
                attempted: false,
            });
        }
    }

    Ok(PlanResult::Ready(SwitchPlan {
        target_profile: None,
        diffs,
        intents,
        previous_applied: Some(current.clone()),
        next_applied: None,
        confirmation: None,
        path_preview: None,
        blocked_reasons: Vec::new(),
        expected_pre_values,
        expected_system_values,
    }))
}

/// Plan restoring a historical user environment backup snapshot.
pub fn plan_restore_env_backup(
    backup_values: &BTreeMap<String, BaselineValue>,
    current: Option<&AppliedState>,
    env: &dyn EnvStore,
) -> Result<PlanResult, EngineError> {
    if let Some(applied) = current {
        let conflicts = detect_conflicts(applied, env)?;
        if !conflicts.is_empty() {
            return Ok(PlanResult::Conflicts(conflicts));
        }
    }

    let mut diffs = Vec::new();
    let mut intents = Vec::new();
    let mut expected_pre_values = BTreeMap::new();
    let mut expected_system_values = BTreeMap::new();
    let mut blocked_reasons = Vec::new();

    for (norm, target_val) in backup_values {
        let display_key = match target_val {
            BaselineValue::Present(v) => v.name.clone(),
            BaselineValue::Missing => current
                .and_then(|a| a.managed_keys.get(norm))
                .map(|m| m.key.clone())
                .unwrap_or_else(|| norm.clone()),
        };
        let cur_user = env.read_user_value(&display_key)?;
        let sys_val = env.read_system_value(&display_key)?;
        let sys_str = match &sys_val {
            BaselineValue::Present(v) => v.decode_string(),
            BaselineValue::Missing => None,
        };
        expected_pre_values.insert(norm.clone(), cur_user.clone());
        expected_system_values.insert(norm.clone(), sys_str.clone());

        if let BaselineValue::Present(v) = &cur_user {
            if !v.reg_type.is_supported() {
                blocked_reasons.push(format!(
                    "变量 {} 当前注册表类型为 {:?}，不支持自动覆盖",
                    display_key, v.reg_type
                ));
                continue;
            }
        }

        if cur_user != *target_val {
            let category = if norm == "PATH" {
                DiffCategory::PathRestore
            } else {
                DiffCategory::Restore
            };
            diffs.push(DiffItem {
                normalized_key: norm.clone(),
                key: display_key.clone(),
                category,
                before: cur_user.clone(),
                after: target_val.clone(),
                system_value: sys_str,
                note: Some("从历史备份恢复用户级值".to_string()),
            });
            intents.push(WriteIntent {
                normalized_key: norm.clone(),
                display_key,
                before: cur_user,
                after: target_val.clone(),
                attempted: false,
            });
        }
    }

    // After restoring an env snapshot, clear active managed state because values now reflect the backup.
    Ok(PlanResult::Ready(SwitchPlan {
        target_profile: None,
        diffs,
        intents,
        previous_applied: current.cloned(),
        next_applied: None,
        confirmation: None,
        path_preview: None,
        blocked_reasons,
        expected_pre_values,
        expected_system_values,
    }))
}

/// Check if a ready `SwitchPlan` matches a previously saved `ConfirmationRecord` for tray quick-switch.
pub fn can_quick_switch(
    plan: &SwitchPlan,
    saved: Option<&ConfirmationRecord>,
) -> bool {
    if !plan.blocked_reasons.is_empty() {
        return false;
    }
    let (Some(current_conf), Some(saved_conf)) = (&plan.confirmation, saved) else {
        return false;
    };
    current_conf.profile_id == saved_conf.profile_id
        && current_conf.revision == saved_conf.revision
        && current_conf.actions == saved_conf.actions
        && current_conf.user_baselines == saved_conf.user_baselines
        && current_conf.system_values == saved_conf.system_values
        && current_conf.path_entries == saved_conf.path_entries
        && current_conf.path_dir_identities == saved_conf.path_dir_identities
        && current_conf.system_path == saved_conf.system_path
        && current_conf.user_path_baseline == saved_conf.user_path_baseline
        && current_conf.command_hits_fingerprint == saved_conf.command_hits_fingerprint
}

/// Execute a confirmed `SwitchPlan` with pre-write backup, PendingRecovery, per-key check & read-back,
/// rollback on failure, and atomic SQLite commit.
pub fn execute_plan(
    plan: &SwitchPlan,
    kind: HistoryActionKind,
    summary: String,
    env: &dyn EnvStore,
    state: &dyn StateStore,
) -> Result<ExecuteOutcome, EngineError> {
    if state.load_pending_recovery()?.is_some() {
        return Err(EngineError::PendingRecoveryActive);
    }
    if !plan.blocked_reasons.is_empty() {
        return Err(EngineError::Blocked(plan.blocked_reasons.join("；")));
    }

    // 1. Re-verify pre-values & system values to catch stale previews before touching anything.
    for (norm, expected_before) in &plan.expected_pre_values {
        let key_name = plan
            .intents
            .iter()
            .find(|i| &i.normalized_key == norm)
            .map(|i| i.display_key.as_str())
            .unwrap_or(norm.as_str());
        let actual = env.read_user_value(key_name)?;
        if &actual != expected_before {
            return Err(EngineError::StalePreview);
        }
    }
    for (norm, expected_sys) in &plan.expected_system_values {
        let actual_sys = match env.read_system_value(norm)? {
            BaselineValue::Present(v) => v.decode_string(),
            BaselineValue::Missing => None,
        };
        if &actual_sys != expected_sys {
            return Err(EngineError::StalePreview);
        }
    }

    // 2. Persist pre-write backup + PendingRecovery in one SQLite transaction.
    let backup_id = Uuid::new_v4().to_string();
    let backup_payload = BackupPayload::UserEnvSnapshot {
        description: format!("{}（执行前自动备份）", summary),
        values: plan.expected_pre_values.clone(),
        applied_profile_id: plan.previous_applied.as_ref().map(|a| a.profile_id.clone()),
    };

    let mut pending = PendingRecovery {
        id: Uuid::new_v4().to_string(),
        operation: summary.clone(),
        previous_applied: plan.previous_applied.clone(),
        target_applied: plan.next_applied.clone(),
        intents: plan.intents.clone(),
        created_at: Utc::now(),
        last_error: None,
    };

    state.begin_switch_tx(&backup_id, &backup_payload, &pending)?;

    // 3. Apply each write intent in deterministic order, checking before & reading back after.
    let mut write_err: Option<String> = None;
    for i in 0..pending.intents.len() {
        let display_key = pending.intents[i].display_key.clone();
        let before = pending.intents[i].before.clone();
        let after = pending.intents[i].after.clone();

        // Re-verify before writing
        match env.read_user_value(&display_key) {
            Ok(actual) if actual == before => {}
            Ok(_) => {
                write_err = Some(format!("写入 {} 前检测到外部并发改动", display_key));
                break;
            }
            Err(e) => {
                write_err = Some(e.to_string());
                break;
            }
        }

        pending.intents[i].attempted = true;
        if let Err(e) = state.update_pending_recovery(&pending) {
            write_err = Some(format!("记录写入意图失败：{}", e));
            break;
        }

        // Write or delete
        let op_res = apply_baseline_value(env, &display_key, &after);
        if let Err(e) = op_res {
            write_err = Some(e.to_string());
            break;
        }

        // Read back & verify
        match env.read_user_value(&display_key) {
            Ok(readback) if readback == after => {}
            Ok(_) => {
                write_err = Some(format!("写入 {} 后读回校验不一致", display_key));
                break;
            }
            Err(e) => {
                write_err = Some(format!("写入 {} 后读回失败：{}", display_key, e));
                break;
            }
        }
    }

    // 4. Whole-batch verification (including Path new env block sanity check if Path changed)
    if write_err.is_none() {
        for intent in &pending.intents {
            match env.read_user_value(&intent.display_key) {
                Ok(actual) if actual == intent.after => {}
                Ok(_) => {
                    write_err = Some(format!("整批核对失败：{} 值与预期不符", intent.display_key));
                    break;
                }
                Err(e) => {
                    write_err = Some(e.to_string());
                    break;
                }
            }
        }
    }

    if write_err.is_none() && pending.intents.iter().any(|i| i.normalized_key == "PATH") {
        if let Err(e) = env.read_effective_env_block() {
            write_err = Some(format!("新环境块核验失败：{}", e));
        }
    }

    // 5. On failure, rollback attempted writes in reverse order.
    if let Some(err_msg) = write_err {
        pending.last_error = Some(err_msg.clone());
        let _ = state.update_pending_recovery(&pending);
        let rec = recover_pending(&pending, env, state)?;
        return Ok(ExecuteOutcome {
            applied: rec.applied,
            broadcast: rec.broadcast.unwrap_or(BroadcastResult::Sent),
            rollback_performed: true,
            rollback_conflicts: rec.conflicts,
            error_message: Some(format!("{}；{}", err_msg, rec.message)),
        });
    }

    // 6. Commit AppliedState + History + Confirmation and clear PendingRecovery atomically.
    let history = HistoryEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        kind,
        summary,
        success: true,
        error_code: None,
        profile_id: plan.target_profile.as_ref().map(|(id, _, _)| id.clone()),
        profile_revision: plan.target_profile.as_ref().map(|(_, _, rev)| *rev),
        backup_id: Some(backup_id),
        backup_kind: Some(BackupKind::UserEnvSnapshot),
    };

    if let Err(commit_err) = state.commit_switch_tx(
        plan.next_applied.as_ref(),
        plan.confirmation.as_ref(),
        &history,
    ) {
        // SQLite commit failed after registry writes -> rollback registry writes!
        pending.last_error = Some(format!("状态提交失败：{}", commit_err));
        let _ = state.update_pending_recovery(&pending);
        let rec = recover_pending(&pending, env, state)?;
        return Ok(ExecuteOutcome {
            applied: rec.applied,
            broadcast: rec.broadcast.unwrap_or(BroadcastResult::Sent),
            rollback_performed: true,
            rollback_conflicts: rec.conflicts,
            error_message: Some(format!("状态提交失败：{}；{}", commit_err, rec.message)),
        });
    }

    // 7. Broadcast WM_SETTINGCHANGE (timeout reported independently).
    let broadcast = env.broadcast_setting_change();

    Ok(ExecuteOutcome {
        applied: plan.next_applied.clone(),
        broadcast,
        rollback_performed: false,
        rollback_conflicts: Vec::new(),
        error_message: None,
    })
}

/// Recover from an unfinished `PendingRecovery` (either mid-switch failure or crash restart).
/// Walks attempted intents in reverse order:
/// - current == after -> write back before
/// - current == before -> skip
/// - otherwise -> mark as external conflict and preserve current value!
pub fn recover_pending(
    pending: &PendingRecovery,
    env: &dyn EnvStore,
    state: &dyn StateStore,
) -> Result<RecoveryOutcome, EngineError> {
    let mut conflicts = Vec::new();
    let mut write_errors = Vec::new();

    for intent in pending.intents.iter().rev() {
        if !intent.attempted {
            continue;
        }
        let current = match env.read_user_value(&intent.display_key) {
            Ok(v) => v,
            Err(e) => {
                write_errors.push(e.to_string());
                continue;
            }
        };

        if current == intent.before {
            continue;
        } else if current == intent.after {
            if let Err(e) = apply_baseline_value(env, &intent.display_key, &intent.before) {
                write_errors.push(e.to_string());
            } else if let Ok(verify) = env.read_user_value(&intent.display_key) {
                if verify != intent.before {
                    write_errors.push(format!("回滚 {} 后读回不一致", intent.display_key));
                }
            }
        } else {
            // External modification happened after crash/failure -> preserve it and report conflict!
            conflicts.push(ConflictItem {
                normalized_key: intent.normalized_key.clone(),
                key: intent.display_key.clone(),
                current,
                expected: intent.after.clone(),
                baseline: intent.before.clone(),
            });
        }
    }

    if conflicts.is_empty() && write_errors.is_empty() {
        let history = HistoryEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            kind: HistoryActionKind::CrashRecovery,
            summary: format!("已自动撤销未完成的操作：{}", pending.operation),
            success: true,
            error_code: None,
            profile_id: pending.previous_applied.as_ref().map(|a| a.profile_id.clone()),
            profile_revision: pending.previous_applied.as_ref().map(|a| a.revision),
            backup_id: None,
            backup_kind: None,
        };
        state.clear_pending_recovery_and_record(pending.previous_applied.as_ref(), &history)?;
        let broadcast = env.broadcast_setting_change();
        Ok(RecoveryOutcome {
            resolved: true,
            applied: pending.previous_applied.clone(),
            conflicts: Vec::new(),
            broadcast: Some(broadcast),
            message: "已安全撤销本次未完成的变更并恢复原状态".to_string(),
        })
    } else {
        let mut reasons = Vec::new();
        if !conflicts.is_empty() {
            reasons.push(format!(
                "{} 个变量存在后续外部改动，已保留其现值等待复核",
                conflicts.len()
            ));
        }
        if !write_errors.is_empty() {
            reasons.push(format!("回滚写入错误：{}", write_errors.join("；")));
        }
        Ok(RecoveryOutcome {
            resolved: false,
            applied: pending.previous_applied.clone(),
            conflicts,
            broadcast: None,
            message: reasons.join("；"),
        })
    }
}

/// Resolve external conflicts by deactivating the active profile while preserving conflicted keys'
/// current external values, and restoring non-conflicted managed keys to their original baselines.
pub fn resolve_conflicts_deactivate_keep_external(
    current: &AppliedState,
    env: &dyn EnvStore,
    state: &dyn StateStore,
) -> Result<ExecuteOutcome, EngineError> {
    let mut diffs = Vec::new();
    let mut intents = Vec::new();
    let mut expected_pre_values = BTreeMap::new();
    let mut expected_system_values = BTreeMap::new();
    let mut kept_count = 0usize;

    for (norm, managed) in &current.managed_keys {
        let cur_user = env.read_user_value(&managed.key)?;
        let sys_str = match env.read_system_value(&managed.key)? {
            BaselineValue::Present(v) => v.decode_string(),
            BaselineValue::Missing => None,
        };
        expected_pre_values.insert(norm.clone(), cur_user.clone());
        expected_system_values.insert(norm.clone(), sys_str.clone());

        if cur_user == managed.expected {
            // Still matches expected -> restore original baseline
            if cur_user != managed.baseline {
                diffs.push(DiffItem {
                    normalized_key: norm.clone(),
                    key: managed.key.clone(),
                    category: if norm == "PATH" {
                        DiffCategory::PathRestore
                    } else {
                        DiffCategory::Restore
                    },
                    before: cur_user.clone(),
                    after: managed.baseline.clone(),
                    system_value: sys_str,
                    note: Some("未受外部改动影响，恢复原基线".to_string()),
                });
                intents.push(WriteIntent {
                    normalized_key: norm.clone(),
                    display_key: managed.key.clone(),
                    before: cur_user,
                    after: managed.baseline.clone(),
                    attempted: false,
                });
            }
        } else {
            // Conflicted key -> abandon management and keep current external value
            kept_count += 1;
        }
    }

    let plan = SwitchPlan {
        target_profile: None,
        diffs,
        intents,
        previous_applied: Some(current.clone()),
        next_applied: None,
        confirmation: None,
        path_preview: None,
        blocked_reasons: Vec::new(),
        expected_pre_values,
        expected_system_values,
    };

    let summary = format!(
        "停用「{}」并保留 {} 项外部改动",
        current.profile_name, kept_count
    );
    execute_plan(
        &plan,
        HistoryActionKind::ConflictResolve,
        summary,
        env,
        state,
    )
}

fn apply_baseline_value(
    env: &dyn EnvStore,
    key: &str,
    target: &BaselineValue,
) -> Result<(), EngineError> {
    match target {
        BaselineValue::Present(val) => env.write_user_value(val),
        BaselineValue::Missing => env.delete_user_value(key),
    }
}

/// Build a manual backup snapshot of currently managed user variables (or all user vars if none active).
pub fn build_manual_backup_snapshot(
    current: Option<&AppliedState>,
    env: &dyn EnvStore,
) -> Result<BackupPayload, EngineError> {
    let mut values = BTreeMap::new();
    let description = if let Some(applied) = current {
        for (norm, managed) in &applied.managed_keys {
            let cur = env.read_user_value(&managed.key)?;
            values.insert(norm.clone(), cur);
        }
        format!("手动备份（当前方案：{}，{} 项受管变量）", applied.profile_name, values.len())
    } else {
        for (k, v) in env.list_user_values()? {
            values.insert(normalize_key(&k), BaselineValue::Present(v));
        }
        format!("手动备份（当前用户变量快照，{} 项）", values.len())
    };
    Ok(BackupPayload::UserEnvSnapshot {
        description,
        values,
        applied_profile_id: current.map(|a| a.profile_id.clone()),
    })
}
