use crate::core::engine::{
    build_manual_backup_snapshot, can_quick_switch, detect_conflicts, execute_plan,
    plan_apply_profile, plan_deactivate, plan_restore_env_backup, recover_pending,
    resolve_conflicts_deactivate_keep_external, BroadcastResult, EngineError, EnvStore, PlanResult,
    StateStore, SwitchPlan,
};
use crate::core::model::{
    normalize_key, AppSettings, AppliedState, BackupKind, BackupPayload, BaselineValue,
    ConflictItem, EnvDisplayRow, EnvScope, HistoryActionKind, HistoryEntry, PendingRecovery,
    Profile, RegType, RegistryValue,
};
use crate::core::path::{evaluate_path_preview, PathInspector, PathPreview, MAX_ENV_VALUE_LEN};
use crate::platform::windows::{
    is_process_elevated, launch_verification_powershell, set_launch_at_startup,
};
use crate::storage::Storage;
use cpui::Waker;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub enum WorkerCommand {
    Initialize,
    RefreshStatus,
    CreateProfile {
        name: String,
        note: String,
    },
    CreateProfileWithContent {
        name: String,
        note: String,
        raw_text: String,
        path_entries: Vec<String>,
    },
    SaveProfileContent {
        profile_id: String,
        raw_text: String,
        path_entries: Vec<String>,
    },
    RenameProfile {
        profile_id: String,
        name: String,
        note: Option<String>,
    },
    DuplicateProfile {
        profile_id: String,
    },
    DeleteProfile {
        profile_id: String,
    },
    PreviewOrSwitchProfile {
        profile_id: String,
        allow_quick_switch: bool,
        from_tray: bool,
    },
    DeactivateActive {
        allow_quick_switch: bool,
        from_tray: bool,
    },
    ExecutePlan {
        plan: Box<SwitchPlan>,
        kind: HistoryActionKind,
        summary: String,
    },
    ResolveConflictsKeepExternal,
    EvaluatePathPreview {
        entries: Vec<String>,
    },
    LoadCurrentEnv,
    CreateManualBackup,
    CreateManualSystemBackup,
    InspectBackup {
        backup_id: String,
        title: String,
    },
    PreviewRestoreBackup {
        backup_id: String,
    },
    ExecuteRestoreProfile {
        profile_id: String,
        raw_text: String,
        path_entries: Vec<String>,
        from_revision: u64,
    },
    ExecuteRestoreSystemSnapshot {
        description: String,
        values: BTreeMap<String, BaselineValue>,
    },
    SaveSettings {
        settings: AppSettings,
    },
    DirectSetEnvVar {
        scope: EnvScope,
        original_key: Option<String>,
        key: String,
        value: String,
        reg_type: RegType,
    },
    DirectDeleteEnvVar {
        scope: EnvScope,
        key: String,
    },
    OpenVerificationTerminal,
    CheckForUpdates,
}

#[derive(Debug)]
pub struct EnvViewsSnapshot {
    pub effective: Vec<EnvDisplayRow>,
    pub system: Vec<EnvDisplayRow>,
    pub user: Vec<EnvDisplayRow>,
    pub is_elevated: bool,
}

#[derive(Debug, Clone)]
pub struct SystemRestoreDiffItem {
    pub key: String,
    pub before: BaselineValue,
    pub after: BaselineValue,
}

#[derive(Debug)]
pub enum RestorePreviewData {
    ProfileContent {
        profile_id: String,
        profile_name: String,
        backup_revision: u64,
        backup_text: String,
        backup_path_entries: Vec<String>,
        current_text: String,
        current_path_entries: Vec<String>,
    },
    EnvSnapshot {
        description: String,
        plan: Box<SwitchPlan>,
    },
    SystemSnapshot {
        description: String,
        diffs: Vec<SystemRestoreDiffItem>,
        values: BTreeMap<String, BaselineValue>,
    },
}

#[derive(Debug)]
pub struct AppStateSnapshot {
    pub profiles: Vec<Profile>,
    pub applied: Option<AppliedState>,
    pub conflicts: Vec<ConflictItem>,
    pub pending_recovery: Option<PendingRecovery>,
    pub history: Vec<HistoryEntry>,
    pub settings: AppSettings,
    pub read_only_error: Option<String>,
}

#[derive(Debug)]
pub enum WorkerEvent {
    StateUpdated {
        snapshot: AppStateSnapshot,
        notice: Option<String>,
        broadcast_warning: Option<String>,
        select_profile_id: Option<String>,
    },
    PlanReady {
        plan: Box<SwitchPlan>,
        kind: HistoryActionKind,
        summary: String,
        open_window: bool,
    },
    ConflictsDetected {
        conflicts: Vec<ConflictItem>,
        open_window: bool,
    },
    PathPreviewReady {
        preview: PathPreview,
    },
    EnvViewsLoaded {
        views: EnvViewsSnapshot,
    },
    RestorePreviewReady {
        data: RestorePreviewData,
    },
    BackupContentLoaded {
        title: String,
        payload: BackupPayload,
    },
    UpdateCheckResult(Result<crate::platform::windows::LatestReleaseInfo, String>),
    Error {
        message: String,
        open_window: bool,
    },
}

pub struct WorkerHandle {
    pub tx: Sender<WorkerCommand>,
    pub rx: Receiver<WorkerEvent>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl WorkerHandle {
    pub fn spawn(
        storage: Arc<Storage>,
        env: Arc<dyn EnvStore>,
        inspector: Arc<dyn PathInspector>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (ev_tx, ev_rx) = mpsc::channel::<WorkerEvent>();
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_clone = waker.clone();

        std::thread::Builder::new()
            .name("switchenv-worker".to_string())
            .spawn(move || {
                let send = |ev: WorkerEvent| {
                    let _ = ev_tx.send(ev);
                    if let Some(ref w) = *waker_clone.lock().unwrap() {
                        w.wake();
                    }
                };

                while let Ok(cmd) = cmd_rx.recv() {
                    if matches!(cmd, WorkerCommand::CheckForUpdates) {
                        let tx = ev_tx.clone();
                        let wk = waker_clone.clone();
                        std::thread::spawn(move || {
                            let res = crate::platform::windows::fetch_latest_github_release(
                                "gooddayday009/switchenv",
                            );
                            let _ = tx.send(WorkerEvent::UpdateCheckResult(res));
                            if let Some(ref w) = *wk.lock().unwrap() {
                                w.wake();
                            }
                        });
                        continue;
                    }
                    handle_command(cmd, &storage, env.as_ref(), inspector.as_ref(), &send);
                }
            })
            .expect("failed to spawn switchenv-worker thread");

        Self {
            tx: cmd_tx,
            rx: ev_rx,
            waker,
        }
    }

    pub fn set_waker(&self, w: Waker) {
        *self.waker.lock().unwrap() = Some(w);
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }
}

fn build_snapshot(storage: &Storage, env: &dyn EnvStore) -> AppStateSnapshot {
    let profiles = storage.list_profiles().unwrap_or_default();
    let applied = storage.load_applied_state().ok().flatten();
    let pending_recovery = storage.load_pending_recovery().ok().flatten();
    let conflicts = match &applied {
        Some(a) => detect_conflicts(a, env).unwrap_or_default(),
        None => Vec::new(),
    };
    let history = storage.list_history(200).unwrap_or_default();
    let settings = storage.load_settings().unwrap_or_default();
    let read_only_error = storage.read_only_error();

    AppStateSnapshot {
        profiles,
        applied,
        conflicts,
        pending_recovery,
        history,
        settings,
        read_only_error,
    }
}

fn build_env_views(env: &dyn EnvStore) -> EnvViewsSnapshot {
    let sys_map = env.list_system_values().unwrap_or_default();
    let usr_map = env.list_user_values().unwrap_or_default();
    let eff_map = env.read_effective_env_block().unwrap_or_default();

    let sys_norm: BTreeSet<String> = sys_map.keys().map(|k| normalize_key(k)).collect();
    let usr_norm: BTreeSet<String> = usr_map.keys().map(|k| normalize_key(k)).collect();

    let system: Vec<EnvDisplayRow> = sys_map
        .into_values()
        .map(|v| EnvDisplayRow {
            key: v.name.clone(),
            value: v.decode_string().unwrap_or_else(|| v.display_value()),
            source: format!("系统级 ({})", v.reg_type.label()),
            reg_type: Some(v.reg_type),
        })
        .collect();

    let user: Vec<EnvDisplayRow> = usr_map
        .into_values()
        .map(|v| EnvDisplayRow {
            key: v.name.clone(),
            value: v.decode_string().unwrap_or_else(|| v.display_value()),
            source: format!("用户级 ({})", v.reg_type.label()),
            reg_type: Some(v.reg_type),
        })
        .collect();

    let effective: Vec<EnvDisplayRow> = eff_map
        .into_iter()
        .map(|(k, v)| {
            let norm = normalize_key(&k);
            let in_sys = sys_norm.contains(&norm);
            let in_usr = usr_norm.contains(&norm);
            let source = if norm == "PATH" {
                if in_sys && in_usr {
                    "合并（系统级 + 用户级）".to_string()
                } else if in_sys {
                    "系统级".to_string()
                } else {
                    "用户级".to_string()
                }
            } else if in_usr && in_sys {
                "用户级（覆盖系统级）".to_string()
            } else if in_usr {
                "用户级".to_string()
            } else if in_sys {
                "系统级".to_string()
            } else {
                "系统派生".to_string()
            };
            EnvDisplayRow {
                key: k,
                value: v,
                source,
                reg_type: None,
            }
        })
        .collect();

    EnvViewsSnapshot {
        effective,
        system,
        user,
        is_elevated: is_process_elevated(),
    }
}

fn broadcast_warning(res: &BroadcastResult) -> Option<String> {
    match res {
        BroadcastResult::Sent => None,
        BroadcastResult::TimedOut => {
            Some("已写入注册表，但系统刷新通知超时（新打开的验证终端仍可读取最新环境）".to_string())
        }
        BroadcastResult::Failed(e) => Some(format!("已写入注册表，但刷新广播失败：{}", e)),
    }
}

fn handle_command(
    cmd: WorkerCommand,
    storage: &Storage,
    env: &dyn EnvStore,
    inspector: &dyn PathInspector,
    send: &dyn Fn(WorkerEvent),
) {
    match cmd {
        WorkerCommand::Initialize => {
            let _ = storage.seed_default_profiles_if_empty();
            let mut notice = None;
            let mut bwarn = None;
            if let Ok(Some(pending)) = storage.load_pending_recovery() {
                match recover_pending(&pending, env, storage) {
                    Ok(rec) => {
                        notice = Some(format!("启动恢复：{}", rec.message));
                        if let Some(ref b) = rec.broadcast {
                            bwarn = broadcast_warning(b);
                        }
                    }
                    Err(e) => {
                        notice = Some(format!("启动恢复失败：{}", e));
                    }
                }
            }
            let snapshot = build_snapshot(storage, env);
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice,
                broadcast_warning: bwarn,
                select_profile_id: None,
            });
        }
        WorkerCommand::RefreshStatus => {
            let snapshot = build_snapshot(storage, env);
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: None,
                broadcast_warning: None,
                select_profile_id: None,
            });
        }
        WorkerCommand::CreateProfile { name, note } => {
            match storage.create_profile(&name, &note, "", Vec::new()) {
                Ok(p) => {
                    let snapshot = build_snapshot(storage, env);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(format!("已创建方案「{}」", p.name)),
                        broadcast_warning: None,
                        select_profile_id: Some(p.id),
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::CreateProfileWithContent {
            name,
            note,
            raw_text,
            path_entries,
        } => match storage.create_profile(&name, &note, &raw_text, path_entries) {
            Ok(p) => {
                let snapshot = build_snapshot(storage, env);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(format!("已导入为新方案「{}」", p.name)),
                    broadcast_warning: None,
                    select_profile_id: Some(p.id),
                });
            }
            Err(e) => send(WorkerEvent::Error {
                message: e.to_string(),
                open_window: false,
            }),
        },
        WorkerCommand::SaveProfileContent {
            profile_id,
            raw_text,
            path_entries,
        } => {
            // Validate Path entries before saving (matching prototype pathValidationSummary gate)
            if !path_entries.is_empty() {
                let sys_path = match env.read_system_value("Path") {
                    Ok(BaselineValue::Present(v)) => v.decode_string(),
                    _ => None,
                };
                let cur_user_path = env
                    .read_user_value("Path")
                    .unwrap_or(BaselineValue::Missing);
                let preview = evaluate_path_preview(
                    &path_entries,
                    sys_path.as_deref(),
                    &cur_user_path,
                    inspector,
                );
                if preview.has_blocking_errors {
                    let blocked: Vec<_> = preview
                        .validations
                        .iter()
                        .filter_map(|v| match &v.status {
                            crate::core::path::PathEntryStatus::Blocked { reason } => {
                                Some(format!("{} — {}", v.raw, reason))
                            }
                            _ => None,
                        })
                        .collect();
                    let msg = if let Some(first) = blocked.first() {
                        format!(
                            "Path 保存校验未通过（共 {} 项阻止）：{}",
                            blocked.len(),
                            first
                        )
                    } else {
                        preview
                            .length_error
                            .unwrap_or_else(|| "Path 保存校验未通过".to_string())
                    };
                    send(WorkerEvent::Error {
                        message: msg,
                        open_window: false,
                    });
                    return;
                }
            }

            match storage.update_profile_content(
                &profile_id,
                &raw_text,
                path_entries,
                HistoryActionKind::ProfileEdit,
                None,
            ) {
                Ok(p) => {
                    let snapshot = build_snapshot(storage, env);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(format!("方案已保存（{} v{}）", p.name, p.revision)),
                        broadcast_warning: None,
                        select_profile_id: Some(p.id),
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::RenameProfile {
            profile_id,
            name,
            note,
        } => match storage.rename_profile(&profile_id, &name, note.as_deref()) {
            Ok(()) => {
                let snapshot = build_snapshot(storage, env);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(format!("已重命名为「{}」", name)),
                    broadcast_warning: None,
                    select_profile_id: Some(profile_id),
                });
            }
            Err(e) => send(WorkerEvent::Error {
                message: e.to_string(),
                open_window: false,
            }),
        },
        WorkerCommand::DuplicateProfile { profile_id } => {
            match storage.duplicate_profile(&profile_id) {
                Ok(p) => {
                    let snapshot = build_snapshot(storage, env);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(format!("已复制方案「{}」", p.name)),
                        broadcast_warning: None,
                        select_profile_id: Some(p.id),
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::DeleteProfile { profile_id } => match storage.delete_profile(&profile_id) {
            Ok(()) => {
                let snapshot = build_snapshot(storage, env);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some("已删除方案".to_string()),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
            }
            Err(e) => send(WorkerEvent::Error {
                message: e.to_string(),
                open_window: false,
            }),
        },
        WorkerCommand::PreviewOrSwitchProfile {
            profile_id,
            allow_quick_switch,
            from_tray,
        } => {
            let profile = match storage.get_profile(&profile_id) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    send(WorkerEvent::Error {
                        message: "找不到指定方案".to_string(),
                        open_window: from_tray,
                    });
                    return;
                }
                Err(e) => {
                    send(WorkerEvent::Error {
                        message: e.to_string(),
                        open_window: from_tray,
                    });
                    return;
                }
            };
            let current = storage.load_applied_state().ok().flatten();
            let saved_conf = storage.load_confirmation(&profile_id).ok().flatten();
            match plan_apply_profile(&profile, current.as_ref(), env, inspector) {
                Ok(PlanResult::Conflicts(conflicts)) => {
                    send(WorkerEvent::ConflictsDetected {
                        conflicts,
                        open_window: from_tray,
                    });
                }
                Ok(PlanResult::Ready(plan)) => {
                    let summary = format!("应用方案「{}」（v{}）", profile.name, profile.revision);
                    if allow_quick_switch && can_quick_switch(&plan, saved_conf.as_ref()) {
                        match execute_plan(&plan, HistoryActionKind::Apply, summary, env, storage) {
                            Ok(outcome) => {
                                let snapshot = build_snapshot(storage, env);
                                let notice = outcome.error_message.unwrap_or_else(|| {
                                    format!("已切换至「{}」", profile.name)
                                });
                                send(WorkerEvent::StateUpdated {
                                    snapshot,
                                    notice: Some(notice),
                                    broadcast_warning: broadcast_warning(&outcome.broadcast),
                                    select_profile_id: Some(profile_id),
                                });
                            }
                            Err(EngineError::StalePreview) => {
                                // Re-open diff review on stale preview
                                send(WorkerEvent::PlanReady {
                                    plan: Box::new(plan),
                                    kind: HistoryActionKind::Apply,
                                    summary: format!(
                                        "应用方案「{}」（v{}）",
                                        profile.name, profile.revision
                                    ),
                                    open_window: from_tray,
                                });
                            }
                            Err(e) => send(WorkerEvent::Error {
                                message: e.to_string(),
                                open_window: from_tray,
                            }),
                        }
                    } else {
                        send(WorkerEvent::PlanReady {
                            plan: Box::new(plan),
                            kind: HistoryActionKind::Apply,
                            summary,
                            open_window: from_tray,
                        });
                    }
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: from_tray,
                }),
            }
        }
        WorkerCommand::DeactivateActive {
            allow_quick_switch,
            from_tray,
        } => {
            let Some(current) = storage.load_applied_state().ok().flatten() else {
                return;
            };
            match plan_deactivate(&current, env) {
                Ok(PlanResult::Conflicts(conflicts)) => {
                    send(WorkerEvent::ConflictsDetected {
                        conflicts,
                        open_window: from_tray,
                    });
                }
                Ok(PlanResult::Ready(plan)) => {
                    let summary = format!("停用方案「{}」并恢复原值", current.profile_name);
                    if allow_quick_switch {
                        match execute_plan(
                            &plan,
                            HistoryActionKind::Deactivate,
                            summary,
                            env,
                            storage,
                        ) {
                            Ok(outcome) => {
                                let snapshot = build_snapshot(storage, env);
                                let notice = outcome.error_message.unwrap_or_else(|| {
                                    format!("已停用「{}」并恢复原有用户环境变量", current.profile_name)
                                });
                                send(WorkerEvent::StateUpdated {
                                    snapshot,
                                    notice: Some(notice),
                                    broadcast_warning: broadcast_warning(&outcome.broadcast),
                                    select_profile_id: None,
                                });
                            }
                            Err(e) => send(WorkerEvent::Error {
                                message: e.to_string(),
                                open_window: from_tray,
                            }),
                        }
                    } else {
                        send(WorkerEvent::PlanReady {
                            plan: Box::new(plan),
                            kind: HistoryActionKind::Deactivate,
                            summary,
                            open_window: from_tray,
                        });
                    }
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: from_tray,
                }),
            }
        }
        WorkerCommand::ExecutePlan {
            plan,
            kind,
            summary,
        } => match execute_plan(&plan, kind, summary.clone(), env, storage) {
            Ok(outcome) => {
                let snapshot = build_snapshot(storage, env);
                let notice = outcome.error_message.unwrap_or_else(|| {
                    if let Some(ref a) = outcome.applied {
                        format!("{} 已生效", a.profile_name)
                    } else {
                        format!("已完成：{}", summary)
                    }
                });
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(notice),
                    broadcast_warning: broadcast_warning(&outcome.broadcast),
                    select_profile_id: None,
                });
            }
            Err(EngineError::StalePreview) => {
                send(WorkerEvent::Error {
                    message: "环境在预览后被外部改动，请重新点击预览以核对最新差异".to_string(),
                    open_window: false,
                });
            }
            Err(e) => send(WorkerEvent::Error {
                message: e.to_string(),
                open_window: false,
            }),
        },
        WorkerCommand::ResolveConflictsKeepExternal => {
            let Some(current) = storage.load_applied_state().ok().flatten() else {
                return;
            };
            match resolve_conflicts_deactivate_keep_external(&current, env, storage) {
                Ok(outcome) => {
                    let snapshot = build_snapshot(storage, env);
                    let notice = outcome.error_message.unwrap_or_else(|| {
                        "已停用方案并保留外部修改的变量值".to_string()
                    });
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
                        broadcast_warning: broadcast_warning(&outcome.broadcast),
                        select_profile_id: None,
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::EvaluatePathPreview { entries } => {
            let sys_path = match env.read_system_value("Path") {
                Ok(BaselineValue::Present(v)) => v.decode_string(),
                _ => None,
            };
            let current = storage.load_applied_state().ok().flatten();
            let cur_user_path = env
                .read_user_value("Path")
                .unwrap_or(BaselineValue::Missing);
            let baseline = current
                .and_then(|a| a.managed_keys.get("PATH").map(|m| m.baseline.clone()))
                .unwrap_or(cur_user_path);
            let preview =
                evaluate_path_preview(&entries, sys_path.as_deref(), &baseline, inspector);
            send(WorkerEvent::PathPreviewReady { preview });
        }
        WorkerCommand::LoadCurrentEnv => {
            send(WorkerEvent::EnvViewsLoaded {
                views: build_env_views(env),
            });
        }
        WorkerCommand::CreateManualBackup => {
            let current = storage.load_applied_state().ok().flatten();
            match build_manual_backup_snapshot(current.as_ref(), env)
                .and_then(|payload| storage.save_manual_backup(&payload))
            {
                Ok(entry) => {
                    let snapshot = build_snapshot(storage, env);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(format!("已创建备份：{}", entry.summary)),
                        broadcast_warning: None,
                        select_profile_id: None,
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::CreateManualSystemBackup => {
            let sys_map = env.list_system_values().unwrap_or_default();
            let mut values = BTreeMap::new();
            for (k, v) in sys_map {
                values.insert(normalize_key(&k), BaselineValue::Present(v));
            }
            let payload = BackupPayload::SystemEnvSnapshot {
                description: format!("手动备份系统级环境变量（HKLM，{} 项）", values.len()),
                values,
            };
            match storage.save_manual_backup(&payload) {
                Ok(entry) => {
                    let snapshot = build_snapshot(storage, env);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(format!("已创建系统备份：{}", entry.summary)),
                        broadcast_warning: None,
                        select_profile_id: None,
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::InspectBackup { backup_id, title } => {
            match storage.load_backup(&backup_id) {
                Ok(Some(payload)) => send(WorkerEvent::BackupContentLoaded { title, payload }),
                Ok(None) => send(WorkerEvent::Error {
                    message: "未找到对应的备份记录".to_string(),
                    open_window: false,
                }),
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::PreviewRestoreBackup { backup_id } => {
            match storage.load_backup(&backup_id) {
                Ok(Some(BackupPayload::ProfileContent {
                    profile_id,
                    profile_name,
                    revision,
                    raw_text,
                    path_entries,
                })) => {
                    let current_profile = storage.get_profile(&profile_id).ok().flatten();
                    let (cur_text, cur_paths) = current_profile
                        .map(|p| (p.raw_text, p.path_entries))
                        .unwrap_or_default();
                    send(WorkerEvent::RestorePreviewReady {
                        data: RestorePreviewData::ProfileContent {
                            profile_id,
                            profile_name,
                            backup_revision: revision,
                            backup_text: raw_text,
                            backup_path_entries: path_entries,
                            current_text: cur_text,
                            current_path_entries: cur_paths,
                        },
                    });
                }
                Ok(Some(BackupPayload::UserEnvSnapshot {
                    description,
                    values,
                    ..
                })) => {
                    let current = storage.load_applied_state().ok().flatten();
                    match plan_restore_env_backup(&values, current.as_ref(), env) {
                        Ok(PlanResult::Conflicts(conflicts)) => {
                            send(WorkerEvent::ConflictsDetected {
                                conflicts,
                                open_window: false,
                            });
                        }
                        Ok(PlanResult::Ready(plan)) => {
                            send(WorkerEvent::RestorePreviewReady {
                                data: RestorePreviewData::EnvSnapshot {
                                    description,
                                    plan: Box::new(plan),
                                },
                            });
                        }
                        Err(e) => send(WorkerEvent::Error {
                            message: e.to_string(),
                            open_window: false,
                        }),
                    }
                }
                Ok(Some(BackupPayload::SystemEnvSnapshot {
                    description,
                    values,
                })) => {
                    let mut diffs = Vec::new();
                    for (norm, target_val) in &values {
                        let key_name = match target_val {
                            BaselineValue::Present(v) => v.name.clone(),
                            BaselineValue::Missing => norm.clone(),
                        };
                        let cur_val = env
                            .read_system_value(&key_name)
                            .unwrap_or(BaselineValue::Missing);
                        if cur_val != *target_val {
                            diffs.push(SystemRestoreDiffItem {
                                key: key_name,
                                before: cur_val,
                                after: target_val.clone(),
                            });
                        }
                    }
                    send(WorkerEvent::RestorePreviewReady {
                        data: RestorePreviewData::SystemSnapshot {
                            description,
                            diffs,
                            values,
                        },
                    });
                }
                Ok(None) => send(WorkerEvent::Error {
                    message: "未找到对应的备份记录".to_string(),
                    open_window: false,
                }),
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::ExecuteRestoreSystemSnapshot {
            description,
            values,
        } => {
            // Capture pre-restore system values for safety backup
            let mut pre_backup_values = BTreeMap::new();
            for (norm, target_val) in &values {
                let key_name = match target_val {
                    BaselineValue::Present(v) => v.name.clone(),
                    BaselineValue::Missing => norm.clone(),
                };
                if let Ok(cur) = env.read_system_value(&key_name) {
                    pre_backup_values.insert(norm.clone(), cur);
                }
            }

            // Apply each system key
            for (norm, target_val) in &values {
                let res = match target_val {
                    BaselineValue::Present(v) => env.write_system_value(v),
                    BaselineValue::Missing => env.delete_system_value(norm),
                };
                if let Err(e) = res {
                    send(WorkerEvent::Error {
                        message: e.to_string(),
                        open_window: false,
                    });
                    return;
                }
            }

            let bcast = env.broadcast_setting_change();
            let backup_id = uuid::Uuid::new_v4().to_string();
            let backup_payload = BackupPayload::SystemEnvSnapshot {
                description: format!("恢复系统备份前自动快照（{}）", description),
                values: pre_backup_values,
            };
            let entry = HistoryEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: chrono::Utc::now(),
                kind: HistoryActionKind::EnvRestore,
                summary: format!("恢复系统级环境备份：{}", description),
                success: true,
                error_code: None,
                profile_id: None,
                profile_revision: None,
                backup_id: Some(backup_id.clone()),
                backup_kind: Some(BackupKind::SystemEnvSnapshot),
            };
            let _ = storage.record_backup_with_history(
                &backup_id,
                "SystemEnvSnapshot",
                &backup_payload,
                &entry,
            );

            let snapshot = build_snapshot(storage, env);
            send(WorkerEvent::EnvViewsLoaded {
                views: build_env_views(env),
            });
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(format!("已恢复系统级备份：{}", description)),
                broadcast_warning: broadcast_warning(&bcast),
                select_profile_id: None,
            });
        }
        WorkerCommand::ExecuteRestoreProfile {
            profile_id,
            raw_text,
            path_entries,
            from_revision,
        } => {
            let summary = Some(format!(
                "从历史备份（v{}）恢复方案内容（当前生效环境不变，需重新应用）",
                from_revision
            ));
            match storage.update_profile_content(
                &profile_id,
                &raw_text,
                path_entries,
                HistoryActionKind::ProfileRestore,
                summary,
            ) {
                Ok(p) => {
                    let snapshot = build_snapshot(storage, env);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(format!(
                            "已恢复方案「{}」的内容为 v{}（如方案已启用，请重新应用以更新环境变量）",
                            p.name, p.revision
                        )),
                        broadcast_warning: None,
                        select_profile_id: Some(p.id),
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                }),
            }
        }
        WorkerCommand::SaveSettings { settings } => {
            if let Err(e) = set_launch_at_startup(settings.launch_at_startup) {
                send(WorkerEvent::Error {
                    message: e,
                    open_window: false,
                });
                return;
            }
            if let Err(e) = storage.save_settings(&settings) {
                send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                });
            } else {
                let snapshot = build_snapshot(storage, env);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some("设置已保存".to_string()),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
            }
        }
        WorkerCommand::DirectSetEnvVar {
            scope,
            original_key,
            key,
            value,
            reg_type,
        } => {
            if value.chars().count() > MAX_ENV_VALUE_LEN {
                send(WorkerEvent::Error {
                    message: format!(
                        "变量 {} 的值超过 8,191 字符限制（当前 {} 字符）",
                        key,
                        value.chars().count()
                    ),
                    open_window: false,
                });
                return;
            }

            let effective_type = if reg_type.is_supported() {
                reg_type
            } else {
                RegType::Sz
            };
            let reg_val = RegistryValue::new_with_type(key.clone(), effective_type, &value);
            let is_rename = original_key
                .as_ref()
                .is_some_and(|orig| normalize_key(orig) != normalize_key(&key));

            let read_key = |k: &str| match scope {
                EnvScope::System => env.read_system_value(k).unwrap_or(BaselineValue::Missing),
                EnvScope::User => env.read_user_value(k).unwrap_or(BaselineValue::Missing),
            };
            let existing = read_key(&key);
            if !is_rename
                && matches!(
                    &existing,
                    BaselineValue::Present(cur)
                        if cur.reg_type == reg_val.reg_type && cur.raw_bytes == reg_val.raw_bytes
                )
            {
                let snapshot = build_snapshot(storage, env);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(format!("{}变量 {} 未发生变化，未写入也未备份", scope.label(), key)),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
                return;
            }

            // Capture before-values for encrypted history backup
            let mut before_values = BTreeMap::new();
            before_values.insert(normalize_key(&key), existing);
            if is_rename {
                if let Some(ref orig) = original_key {
                    before_values.insert(normalize_key(orig), read_key(orig));
                }
            }
            let write_res = match scope {
                EnvScope::System => env.write_system_value(&reg_val),
                EnvScope::User => env.write_user_value(&reg_val),
            };
            if let Err(e) = write_res {
                send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                });
                return;
            }
            // If renamed to a different key name, delete old key
            if let Some(ref orig) = original_key {
                if normalize_key(orig) != normalize_key(&key) {
                    let _ = match scope {
                        EnvScope::System => env.delete_system_value(orig),
                        EnvScope::User => env.delete_user_value(orig),
                    };
                }
            }

            let bcast = env.broadcast_setting_change();
            let backup_id = uuid::Uuid::new_v4().to_string();
            let summary = format!("直接修改{}变量：{}", scope.label(), key);
            let (kind_tag, bkind, backup_payload) = match scope {
                EnvScope::System => (
                    "SystemEnvSnapshot",
                    BackupKind::SystemEnvSnapshot,
                    BackupPayload::SystemEnvSnapshot {
                        description: format!("{}（修改前自动备份）", summary),
                        values: before_values,
                    },
                ),
                EnvScope::User => (
                    "UserEnvSnapshot",
                    BackupKind::UserEnvSnapshot,
                    BackupPayload::UserEnvSnapshot {
                        description: format!("{}（修改前自动备份）", summary),
                        values: before_values,
                        applied_profile_id: storage
                            .load_applied_state()
                            .ok()
                            .flatten()
                            .map(|a| a.profile_id),
                    },
                ),
            };
            let entry = HistoryEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: chrono::Utc::now(),
                kind: HistoryActionKind::DirectEdit,
                summary,
                success: true,
                error_code: None,
                profile_id: None,
                profile_revision: None,
                backup_id: Some(backup_id.clone()),
                backup_kind: Some(bkind),
            };
            let _ = storage.record_backup_with_history(
                &backup_id,
                kind_tag,
                &backup_payload,
                &entry,
            );

            let snapshot = build_snapshot(storage, env);
            send(WorkerEvent::EnvViewsLoaded {
                views: build_env_views(env),
            });
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(format!("已写入{}变量：{}（已自动加密备份原值）", scope.label(), key)),
                broadcast_warning: broadcast_warning(&bcast),
                select_profile_id: None,
            });
        }
        WorkerCommand::DirectDeleteEnvVar { scope, key } => {
            let before_val = match scope {
                EnvScope::System => env.read_system_value(&key).unwrap_or(BaselineValue::Missing),
                EnvScope::User => env.read_user_value(&key).unwrap_or(BaselineValue::Missing),
            };
            if matches!(before_val, BaselineValue::Missing) {
                let snapshot = build_snapshot(storage, env);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(format!("{}变量 {} 不存在，无需删除或备份", scope.label(), key)),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
                return;
            }
            let mut before_values = BTreeMap::new();
            before_values.insert(normalize_key(&key), before_val);

            let del_res = match scope {
                EnvScope::System => env.delete_system_value(&key),
                EnvScope::User => env.delete_user_value(&key),
            };
            if let Err(e) = del_res {
                send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                });
                return;
            }

            let bcast = env.broadcast_setting_change();
            let backup_id = uuid::Uuid::new_v4().to_string();
            let summary = format!("直接删除{}变量：{}", scope.label(), key);
            let (kind_tag, bkind, backup_payload) = match scope {
                EnvScope::System => (
                    "SystemEnvSnapshot",
                    BackupKind::SystemEnvSnapshot,
                    BackupPayload::SystemEnvSnapshot {
                        description: format!("{}（删除前自动备份）", summary),
                        values: before_values,
                    },
                ),
                EnvScope::User => (
                    "UserEnvSnapshot",
                    BackupKind::UserEnvSnapshot,
                    BackupPayload::UserEnvSnapshot {
                        description: format!("{}（删除前自动备份）", summary),
                        values: before_values,
                        applied_profile_id: storage
                            .load_applied_state()
                            .ok()
                            .flatten()
                            .map(|a| a.profile_id),
                    },
                ),
            };
            let entry = HistoryEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: chrono::Utc::now(),
                kind: HistoryActionKind::DirectEdit,
                summary,
                success: true,
                error_code: None,
                profile_id: None,
                profile_revision: None,
                backup_id: Some(backup_id.clone()),
                backup_kind: Some(bkind),
            };
            let _ = storage.record_backup_with_history(
                &backup_id,
                kind_tag,
                &backup_payload,
                &entry,
            );

            let snapshot = build_snapshot(storage, env);
            send(WorkerEvent::EnvViewsLoaded {
                views: build_env_views(env),
            });
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(format!("已删除{}变量：{}（已自动加密备份原值）", scope.label(), key)),
                broadcast_warning: broadcast_warning(&bcast),
                select_profile_id: None,
            });
        }
        WorkerCommand::OpenVerificationTerminal => {
            let active_name = storage
                .load_applied_state()
                .ok()
                .flatten()
                .map(|a| a.profile_name);
            if let Err(e) = launch_verification_powershell(active_name.as_deref()) {
                send(WorkerEvent::Error {
                    message: e,
                    open_window: false,
                });
            }
        }
        WorkerCommand::CheckForUpdates => {}
    }
}
