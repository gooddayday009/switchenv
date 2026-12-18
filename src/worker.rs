use crate::core::engine::{
    build_manual_backup_snapshot, can_quick_switch, detect_conflicts, execute_plan,
    plan_apply_profile, plan_deactivate, plan_restore_env_backup, recover_pending,
    resolve_conflicts_deactivate_keep_external, BroadcastResult, EngineError, EnvStore, PlanResult,
    StateStore, SwitchPlan,
};
use crate::core::model::{
    normalize_key, AppSettings, AppliedState, BackupKind, BackupPayload, BaselineValue,
    ConflictItem, EnvAccessLogEntry, EnvAuditEngineStatus, EnvDisplayRow, EnvScope,
    HistoryActionKind, HistoryEntry, PendingRecovery, Profile, RegType, RegistryValue,
};
use crate::core::path::{evaluate_path_preview, PathInspector, PathPreview, MAX_ENV_VALUE_LEN};
use crate::i18n::{detect_system_language, is_en, set_language, tr};
use crate::platform::audit::{record_verification_terminal_env_read, AuditedEnvStore};
use crate::platform::env_monitor::EnvAuditMonitor;
use crate::platform::usb::{
    clear_volatile_session_keys, decode_usb_key_slot, delete_usb_transfer_bundle,
    find_usb_key_secret, list_usb_disks, list_usb_hidden_volumes, normalize_key_id,
    normalize_volume_guid_path, provision_and_write_usb_key, read_usb_transfer_bundle,
    save_volatile_session_key, write_usb_key_slot, write_usb_transfer_bundle, UsbDiskCandidate,
    UsbHiddenVolumeInfo, DEFAULT_VOLATILE_SESSION_SLOT, USB_HIDDEN_DIR_NAME,
};
use crate::platform::windows::{
    is_process_elevated, launch_verification_powershell, set_launch_at_startup, WindowsTray,
};
use crate::platform::TrayStateSnapshot;
use crate::storage::key_guard::{
    configure_dpapi_mode, configure_master_password_mode, configure_usb_hidden_volume_mode,
    create_transfer_bundle, generate_usb_key_material, inspect_transfer_bundle,
    load_key_guard_config_for_key, open_transfer_bundle, save_bootstrap_ui_prefs_for_key,
    unlock_with_master_password, unlock_with_recovery_code, unlock_with_usb_secret,
    BootstrapUiPrefs, KeyProtectionMode, LockableCrypto, UsbKeyBinding,
};
use crate::storage::{CryptoProvider, Storage};
use cpui::Waker;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub const MIN_MASTER_PASSWORD_CHARS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportTargetSecurityMode {
    Dpapi,
    MasterPassword {
        password: String,
        hint: Option<String>,
    },
    BindCurrentUsb {
        volume_guid_path: Option<String>,
        key_id: Option<String>,
        device_label: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityErrorTarget {
    LockScreen,
    MasterPasswordDialog,
    UsbWizardDialog,
    UsbRecoveryDialog,
    KeyTransferExport,
    KeyTransferImport,
}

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
    LoadEnvAuditLogs {
        force_offline_sync: bool,
    },
    SetEnvAuditPaused {
        paused: bool,
    },
    ClearEnvAuditLogs,
    CheckForUpdates,
    PollHardwareDeviceChange,
    UnlockWithMasterPassword {
        password: String,
    },
    ManualLockSession,
    AutoLockOnSessionChange,
    UnlockWithRecoveryCode {
        recovery_code: String,
        reset_to_dpapi: bool,
    },
    SwitchToDpapiMode,
    SwitchToMasterPasswordMode {
        password: String,
        hint: Option<String>,
    },
    ScanUsbDisks,
    ProvisionAndBindUsbKey {
        disk: UsbDiskCandidate,
        allow_repartition_wipe: bool,
    },
    ExportTransferBundle {
        passphrase: String,
        include_profiles: bool,
        to_usb_hidden_volume: bool,
        file_path: Option<PathBuf>,
    },
    ImportTransferBundle {
        from_usb: Option<(String, String)>,
        file_path: Option<PathBuf>,
        passphrase: String,
        target_mode: ImportTargetSecurityMode,
        delete_usb_bundle_after: bool,
    },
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
    pub key_protection_mode: KeyProtectionMode,
    pub is_locked: bool,
    pub usb_connected_volume: Option<String>,
    pub detected_usb_hidden_volumes: Vec<UsbHiddenVolumeInfo>,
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
    EnvAuditLogsLoaded {
        entries: Vec<EnvAccessLogEntry>,
        external_total: usize,
        self_total: usize,
        status: EnvAuditEngineStatus,
    },
    RestorePreviewReady {
        data: RestorePreviewData,
    },
    BackupContentLoaded {
        title: String,
        payload: BackupPayload,
    },
    UpdateCheckResult(Result<crate::platform::windows::LatestReleaseInfo, String>),
    UsbVolumesRefreshed {
        usb_connected_volume: Option<String>,
        detected_usb_hidden_volumes: Vec<UsbHiddenVolumeInfo>,
    },
    UsbDisksLoaded(Result<Vec<UsbDiskCandidate>, String>),
    UsbKeyProvisioned {
        formatted_key_id: String,
        recovery_code: String,
        volume_guid_path: String,
    },
    MasterPasswordConfigured,
    RecoveryUnlockSucceeded {
        open_usb_rebind_wizard: bool,
    },
    TransferBundleExported {
        target_display: String,
    },
    TransferBundleImported {
        imported_profiles: usize,
        recovery_info: Option<(String, String, String)>,
    },
    SecurityError {
        target: SecurityErrorTarget,
        message: String,
    },
    Error {
        message: String,
        open_window: bool,
    },
}

struct WorkerSecurityCtx {
    storage_arc: Arc<Storage>,
    waker: Arc<Mutex<Option<Waker>>>,
    audit_monitor: EnvAuditMonitor,
    key_path: PathBuf,
    dpapi: Arc<dyn CryptoProvider>,
    lockable_crypto: Arc<LockableCrypto>,
    tray: Arc<Mutex<Option<Arc<WindowsTray>>>>,
    /// True after unlocking via emergency recovery code when the user chose to bind a new USB key,
    /// preventing hotplug checks for the lost USB key from auto-locking mid-wizard.
    rebind_usb_grace: bool,
}

impl WorkerSecurityCtx {
    fn current_waker(&self) -> Option<Waker> {
        self.waker.lock().unwrap().clone()
    }
}

fn notify_tray_locked(sec_ctx: &WorkerSecurityCtx) {
    if let Some(ref t) = *sec_ctx.tray.lock().unwrap() {
        t.update_state(TrayStateSnapshot {
            status_text: tr("SwitchEnv · 已锁定", "SwitchEnv · Locked").to_string(),
            profiles: Vec::new(),
            has_active: false,
        });
    }
}

pub struct WorkerHandle {
    pub tx: Sender<WorkerCommand>,
    pub rx: Receiver<WorkerEvent>,
    waker: Arc<Mutex<Option<Waker>>>,
    tray: Arc<Mutex<Option<Arc<WindowsTray>>>>,
}

impl WorkerHandle {
    pub fn spawn(
        storage: Arc<Storage>,
        env: Arc<dyn EnvStore>,
        inspector: Arc<dyn PathInspector>,
        key_path: PathBuf,
        dpapi: Arc<dyn CryptoProvider>,
        lockable_crypto: Arc<LockableCrypto>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (ev_tx, ev_rx) = mpsc::channel::<WorkerEvent>();
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_clone = waker.clone();
        let tray: Arc<Mutex<Option<Arc<WindowsTray>>>> = Arc::new(Mutex::new(None));
        let tray_clone = tray.clone();

        std::thread::Builder::new()
            .name("switchenv-worker".to_string())
            .spawn(move || {
                let mut sec_ctx = WorkerSecurityCtx {
                    storage_arc: storage.clone(),
                    waker: waker_clone.clone(),
                    audit_monitor: EnvAuditMonitor::new(),
                    key_path,
                    dpapi,
                    lockable_crypto,
                    tray: tray_clone,
                    rebind_usb_grace: false,
                };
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
                    handle_command(
                        cmd,
                        &storage,
                        env.as_ref(),
                        inspector.as_ref(),
                        &mut sec_ctx,
                        &send,
                    );
                }
            })
            .expect("failed to spawn switchenv-worker thread");

        Self {
            tx: cmd_tx,
            rx: ev_rx,
            waker,
            tray,
        }
    }

    pub fn set_waker(&self, w: Waker) {
        *self.waker.lock().unwrap() = Some(w);
    }

    pub fn set_tray(&self, tray: Arc<WindowsTray>) {
        *self.tray.lock().unwrap() = Some(tray);
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }
}

fn current_bootstrap_ui_prefs(storage: &Storage, sec_ctx: &WorkerSecurityCtx) -> BootstrapUiPrefs {
    if !sec_ctx.lockable_crypto.is_locked() {
        if let Ok(settings) = storage.load_settings() {
            return BootstrapUiPrefs::from_app_settings(&settings);
        }
    }
    load_key_guard_config_for_key(&sec_ctx.key_path)
        .map(|c| c.ui_prefs)
        .unwrap_or_default()
}

fn read_usb_secret_from_volume_or_scan(
    volume_guid_path: &str,
    key_id: &str,
) -> Option<Zeroizing<[u8; 32]>> {
    let norm_id = normalize_key_id(key_id);
    if norm_id.is_empty() {
        return None;
    }
    if !volume_guid_path.trim().is_empty() {
        let slot_path = PathBuf::from(normalize_volume_guid_path(volume_guid_path))
            .join(USB_HIDDEN_DIR_NAME)
            .join(format!("{}.key", norm_id));
        if let Ok(raw) = std::fs::read(&slot_path) {
            let zeroed = Zeroizing::new(raw);
            if let Ok(secret) = decode_usb_key_slot(&zeroed) {
                return Some(secret);
            }
        }
    }
    find_usb_key_secret(&norm_id).map(|f| f.secret)
}

fn run_post_unlock_initialization(
    storage: &Storage,
    env: &dyn EnvStore,
    sec_ctx: &mut WorkerSecurityCtx,
    force_reconfigure_audit: bool,
) -> (Option<String>, Option<String>) {
    storage.clear_read_only_error();
    let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
    if let Ok(mut settings) = storage.load_settings() {
        let lang = match settings.language {
            Some(saved) => saved,
            None => {
                let detected = cfg.ui_prefs.language.unwrap_or_else(detect_system_language);
                settings.language = Some(detected);
                let _ = storage.save_settings(&settings);
                detected
            }
        };
        set_language(lang);
        let _ = save_bootstrap_ui_prefs_for_key(
            &sec_ctx.key_path,
            BootstrapUiPrefs::from_app_settings(&settings),
        );
    }
    let _ = storage.seed_default_profiles_if_empty();

    let mut notice = None;
    let mut bwarn = None;
    if let Ok(Some(pending)) = storage.load_pending_recovery() {
        match recover_pending(&pending, env, storage) {
            Ok(rec) => {
                notice = Some(if is_en() {
                    format!("Startup recovery: {}", rec.message)
                } else {
                    format!("启动恢复：{}", rec.message)
                });
                if let Some(ref b) = rec.broadcast {
                    bwarn = broadcast_warning(b);
                }
            }
            Err(e) => {
                notice = Some(if is_en() {
                    format!("Startup recovery failed: {}", e)
                } else {
                    format!("启动恢复失败：{}", e)
                });
            }
        }
    }

    // Backfill & sync plaintext audit watch rules + currently applied profile key names (no values)
    // BEFORE starting/reconciling the live ETW / SACL monitor.
    if let Ok(cur_settings) = storage.load_settings() {
        let prev_meta = storage.load_env_audit_meta().unwrap_or_default();
        let cur_applied = storage.load_applied_state().ok().flatten();
        let _ = storage.sync_env_audit_meta_from_unlocked(&cur_settings, cur_applied.as_ref());
        let engine_mode_changed = prev_meta.enabled != cur_settings.env_audit_enabled
            || prev_meta.sacl_offline != cur_settings.env_audit_sacl_offline;
        if force_reconfigure_audit || engine_mode_changed {
            let waker_opt = sec_ctx.current_waker();
            sec_ctx
                .audit_monitor
                .reconfigure(sec_ctx.storage_arc.clone(), waker_opt);
        } else {
            sec_ctx.audit_monitor.refresh_watch_filter(storage);
        }
    } else if force_reconfigure_audit {
        let waker_opt = sec_ctx.current_waker();
        sec_ctx
            .audit_monitor
            .reconfigure(sec_ctx.storage_arc.clone(), waker_opt);
    }

    (notice, bwarn)
}

fn build_snapshot(
    storage: &Storage,
    env: &dyn EnvStore,
    sec_ctx: &WorkerSecurityCtx,
) -> AppStateSnapshot {
    let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
    let is_locked = sec_ctx.lockable_crypto.is_locked();
    let detected_usb_hidden_volumes = list_usb_hidden_volumes();
    let usb_connected_volume = match &cfg.mode {
        KeyProtectionMode::UsbHiddenVolume { key_id, .. } => {
            find_usb_key_secret(key_id).map(|f| f.volume_guid_path)
        }
        _ => None,
    };

    if is_locked {
        let settings = AppSettings {
            language: cfg.ui_prefs.language,
            appearance: cfg.ui_prefs.appearance,
            run_as_admin: cfg.ui_prefs.run_as_admin,
            ..AppSettings::default()
        };
        if let Some(lang) = settings.language {
            set_language(lang);
        }
        return AppStateSnapshot {
            profiles: Vec::new(),
            applied: None,
            conflicts: Vec::new(),
            pending_recovery: None,
            history: Vec::new(),
            settings,
            read_only_error: None,
            key_protection_mode: cfg.mode,
            is_locked: true,
            usb_connected_volume,
            detected_usb_hidden_volumes,
        };
    }

    let profiles = storage.list_profiles().unwrap_or_default();
    let applied = storage.load_applied_state().ok().flatten();
    let pending_recovery = storage.load_pending_recovery().ok().flatten();
    let conflicts = match &applied {
        Some(a) => {
            let audited = AuditedEnvStore::for_gui(
                env,
                storage,
                tr("常规冲突自检", "Routine Conflict Check"),
                true,
                None,
            );
            detect_conflicts(a, &audited).unwrap_or_default()
        }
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
        key_protection_mode: cfg.mode,
        is_locked: false,
        usb_connected_volume,
        detected_usb_hidden_volumes,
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
            source: format!("{} ({})", tr("系统级", "System"), v.reg_type.label()),
            reg_type: Some(v.reg_type),
        })
        .collect();

    let user: Vec<EnvDisplayRow> = usr_map
        .into_values()
        .map(|v| EnvDisplayRow {
            key: v.name.clone(),
            value: v.decode_string().unwrap_or_else(|| v.display_value()),
            source: format!("{} ({})", tr("用户级", "User"), v.reg_type.label()),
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
                    tr("合并（系统级 + 用户级）", "Merged (System + User)").to_string()
                } else if in_sys {
                    tr("系统级", "System").to_string()
                } else {
                    tr("用户级", "User").to_string()
                }
            } else if in_usr && in_sys {
                tr("用户级（覆盖系统级）", "User (overrides System)").to_string()
            } else if in_usr {
                tr("用户级", "User").to_string()
            } else if in_sys {
                tr("系统级", "System").to_string()
            } else {
                tr("系统派生", "OS Derived").to_string()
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
        BroadcastResult::TimedOut => Some(
            tr(
                "已写入注册表，但系统刷新通知超时（新打开的验证终端仍可读取最新环境）",
                "Written to registry, but WM_SETTINGCHANGE broadcast timed out (new terminals will still read the updated environment)",
            )
            .to_string(),
        ),
        BroadcastResult::Failed(e) => Some(if is_en() {
            format!("Written to registry, but refresh broadcast failed: {}", e)
        } else {
            format!("已写入注册表，但刷新广播失败：{}", e)
        }),
    }
}

fn command_allowed_while_locked(cmd: &WorkerCommand) -> bool {
    matches!(
        cmd,
        WorkerCommand::Initialize
            | WorkerCommand::RefreshStatus
            | WorkerCommand::PollHardwareDeviceChange
            | WorkerCommand::UnlockWithMasterPassword { .. }
            | WorkerCommand::ManualLockSession
            | WorkerCommand::AutoLockOnSessionChange
            | WorkerCommand::UnlockWithRecoveryCode { .. }
            | WorkerCommand::ScanUsbDisks
            | WorkerCommand::ImportTransferBundle { .. }
            | WorkerCommand::SaveSettings { .. }
            | WorkerCommand::CheckForUpdates
    )
}

fn build_audit_loaded_event(storage: &Storage, sec_ctx: &WorkerSecurityCtx) -> WorkerEvent {
    let meta = storage.load_env_audit_meta().unwrap_or_default();
    let include_bg = !meta.fold_self_check;
    let entries = storage.list_env_access_logs(1000, include_bg).unwrap_or_default();
    let (external_total, self_total) = storage
        .count_env_access_logs(include_bg)
        .unwrap_or((0, 0));
    let status = sec_ctx.audit_monitor.status_snapshot();
    WorkerEvent::EnvAuditLogsLoaded {
        entries,
        external_total,
        self_total,
        status,
    }
}

fn handle_command(
    cmd: WorkerCommand,
    storage: &Storage,
    env: &dyn EnvStore,
    inspector: &dyn PathInspector,
    sec_ctx: &mut WorkerSecurityCtx,
    send: &dyn Fn(WorkerEvent),
) {
    if sec_ctx.lockable_crypto.is_locked() && !command_allowed_while_locked(&cmd) {
        send(WorkerEvent::Error {
            message: tr(
                "当前处于锁定状态，请先完成解锁后再执行操作",
                "Application is locked. Please unlock before performing this action.",
            )
            .to_string(),
            open_window: true,
        });
        return;
    }

    match cmd {
        WorkerCommand::Initialize => {
            if sec_ctx.lockable_crypto.is_locked() {
                let waker_opt = sec_ctx.current_waker();
                sec_ctx
                    .audit_monitor
                    .reconfigure(sec_ctx.storage_arc.clone(), waker_opt);
                let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
                if let Some(lang) = cfg.ui_prefs.language {
                    set_language(lang);
                }
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: None,
                    broadcast_warning: None,
                    select_profile_id: None,
                });
                return;
            }

            let (notice, bwarn) = run_post_unlock_initialization(storage, env, sec_ctx, true);
            let snapshot = build_snapshot(storage, env, sec_ctx);
            send(build_audit_loaded_event(storage, sec_ctx));
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice,
                broadcast_warning: bwarn,
                select_profile_id: None,
            });
        }
        WorkerCommand::RefreshStatus => {
            let snapshot = build_snapshot(storage, env, sec_ctx);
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
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = if is_en() {
                        format!("Created profile \"{}\"", p.name)
                    } else {
                        format!("已创建方案「{}」", p.name)
                    };
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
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
                let snapshot = build_snapshot(storage, env, sec_ctx);
                let notice = if is_en() {
                    format!("Imported as new profile \"{}\"", p.name)
                } else {
                    format!("已导入为新方案「{}」", p.name)
                };
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(notice),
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
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("保存方案 Path 安全校验", "Profile Path Validation Check"),
                    false,
                    sec_ctx.current_waker(),
                );
                let sys_path = match audited.read_system_value("Path") {
                    Ok(BaselineValue::Present(v)) => v.decode_string(),
                    _ => None,
                };
                let cur_user_path = audited
                    .read_user_value("Path")
                    .unwrap_or(BaselineValue::Missing);
                drop(audited);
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
                        if is_en() {
                            format!(
                                "Path validation failed ({} blocked): {}",
                                blocked.len(),
                                first
                            )
                        } else {
                            format!(
                                "Path 保存校验未通过（共 {} 项阻止）：{}",
                                blocked.len(),
                                first
                            )
                        }
                    } else {
                        preview.length_error.unwrap_or_else(|| {
                            tr("Path 保存校验未通过", "Path validation failed").to_string()
                        })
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
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = if is_en() {
                        format!("Profile saved ({} v{})", p.name, p.revision)
                    } else {
                        format!("方案已保存（{} v{}）", p.name, p.revision)
                    };
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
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
                let snapshot = build_snapshot(storage, env, sec_ctx);
                let notice = if is_en() {
                    format!("Renamed to \"{}\"", name)
                } else {
                    format!("已重命名为「{}」", name)
                };
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(notice),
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
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = if is_en() {
                        format!("Duplicated profile \"{}\"", p.name)
                    } else {
                        format!("已复制方案「{}」", p.name)
                    };
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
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
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(tr("已删除方案", "Profile deleted").to_string()),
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
                        message: tr("找不到指定方案", "Profile not found").to_string(),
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
            let plan_res = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    if is_en() {
                        format!("Switch check for \"{}\"", profile.name)
                    } else {
                        format!("切换方案「{}」前读取比对", profile.name)
                    },
                    false,
                    sec_ctx.current_waker(),
                );
                plan_apply_profile(&profile, current.as_ref(), &audited, inspector)
            };
            match plan_res {
                Ok(PlanResult::Conflicts(conflicts)) => {
                    send(WorkerEvent::ConflictsDetected {
                        conflicts,
                        open_window: from_tray,
                    });
                }
                Ok(PlanResult::Ready(plan)) => {
                    let summary = if is_en() {
                        format!("Apply profile \"{}\" (v{})", profile.name, profile.revision)
                    } else {
                        format!("应用方案「{}」（v{}）", profile.name, profile.revision)
                    };
                    if allow_quick_switch && can_quick_switch(&plan, saved_conf.as_ref()) {
                        match execute_plan(
                            &plan,
                            HistoryActionKind::Apply,
                            summary.clone(),
                            env,
                            storage,
                        ) {
                            Ok(outcome) => {
                                sec_ctx.audit_monitor.refresh_watch_filter(storage);
                                let snapshot = build_snapshot(storage, env, sec_ctx);
                                let notice = outcome.error_message.unwrap_or_else(|| {
                                    if is_en() {
                                        format!("Switched to \"{}\"", profile.name)
                                    } else {
                                        format!("已切换至「{}」", profile.name)
                                    }
                                });
                                send(WorkerEvent::StateUpdated {
                                    snapshot,
                                    notice: Some(notice),
                                    broadcast_warning: broadcast_warning(&outcome.broadcast),
                                    select_profile_id: Some(profile_id),
                                });
                            }
                            Err(EngineError::StalePreview) => {
                                send(WorkerEvent::PlanReady {
                                    plan: Box::new(plan),
                                    kind: HistoryActionKind::Apply,
                                    summary,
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
            let deact_res = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    if is_en() {
                        format!("Deactivate check for \"{}\"", current.profile_name)
                    } else {
                        format!("停用方案「{}」前读取比对", current.profile_name)
                    },
                    false,
                    sec_ctx.current_waker(),
                );
                plan_deactivate(&current, &audited)
            };
            match deact_res {
                Ok(PlanResult::Conflicts(conflicts)) => {
                    send(WorkerEvent::ConflictsDetected {
                        conflicts,
                        open_window: from_tray,
                    });
                }
                Ok(PlanResult::Ready(plan)) => {
                    let summary = if is_en() {
                        format!("Deactivate \"{}\" & restore originals", current.profile_name)
                    } else {
                        format!("停用方案「{}」并恢复原值", current.profile_name)
                    };
                    if allow_quick_switch {
                        match execute_plan(
                            &plan,
                            HistoryActionKind::Deactivate,
                            summary,
                            env,
                            storage,
                        ) {
                            Ok(outcome) => {
                                sec_ctx.audit_monitor.refresh_watch_filter(storage);
                                let snapshot = build_snapshot(storage, env, sec_ctx);
                                let notice = outcome.error_message.unwrap_or_else(|| {
                                    if is_en() {
                                        format!(
                                            "Deactivated \"{}\" and restored original user variables",
                                            current.profile_name
                                        )
                                    } else {
                                        format!(
                                            "已停用「{}」并恢复原有用户环境变量",
                                            current.profile_name
                                        )
                                    }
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
                sec_ctx.audit_monitor.refresh_watch_filter(storage);
                let snapshot = build_snapshot(storage, env, sec_ctx);
                let notice = outcome.error_message.unwrap_or_else(|| {
                    if let Some(ref a) = outcome.applied {
                        if is_en() {
                            format!("{} is now active", a.profile_name)
                        } else {
                            format!("{} 已生效", a.profile_name)
                        }
                    } else if is_en() {
                        format!("Completed: {}", summary)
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
                    message: tr(
                        "环境在预览后被外部改动，请重新点击预览以核对最新差异",
                        "Environment changed externally after preview. Please preview again to review the latest diff.",
                    )
                    .to_string(),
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
                    sec_ctx.audit_monitor.refresh_watch_filter(storage);
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = outcome.error_message.unwrap_or_else(|| {
                        tr(
                            "已停用方案并保留外部修改的变量值",
                            "Deactivated profile while keeping external modifications",
                        )
                        .to_string()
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
            let audited = AuditedEnvStore::for_gui(
                env,
                storage,
                tr("Path 目录与命中预览", "Path Order & Command Preview"),
                false,
                sec_ctx.current_waker(),
            );
            let sys_path = match audited.read_system_value("Path") {
                Ok(BaselineValue::Present(v)) => v.decode_string(),
                _ => None,
            };
            let current = storage.load_applied_state().ok().flatten();
            let cur_user_path = audited
                .read_user_value("Path")
                .unwrap_or(BaselineValue::Missing);
            drop(audited);
            let baseline = current
                .and_then(|a| a.managed_keys.get("PATH").map(|m| m.baseline.clone()))
                .unwrap_or(cur_user_path);
            let preview =
                evaluate_path_preview(&entries, sys_path.as_deref(), &baseline, inspector);
            send(WorkerEvent::PathPreviewReady { preview });
        }
        WorkerCommand::LoadCurrentEnv => {
            let views = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("查看系统Env面板", "Inspect System Env Panel"),
                    false,
                    sec_ctx.current_waker(),
                );
                build_env_views(&audited)
            };
            send(WorkerEvent::EnvViewsLoaded { views });
        }
        WorkerCommand::CreateManualBackup => {
            let current = storage.load_applied_state().ok().flatten();
            let snap_res = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("手动备份受管用户变量", "Manual Backup User Variables"),
                    false,
                    sec_ctx.current_waker(),
                );
                build_manual_backup_snapshot(current.as_ref(), &audited)
            };
            match snap_res
                .and_then(|payload| storage.save_manual_backup(&payload))
            {
                Ok(entry) => {
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = if is_en() {
                        format!("Backup created: {}", entry.summary)
                    } else {
                        format!("已创建备份：{}", entry.summary)
                    };
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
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
            let sys_map = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("手动备份系统级变量 (HKLM)", "Manual Backup System Env (HKLM)"),
                    false,
                    sec_ctx.current_waker(),
                );
                audited.list_system_values().unwrap_or_default()
            };
            let mut values = BTreeMap::new();
            for (k, v) in sys_map {
                values.insert(normalize_key(&k), BaselineValue::Present(v));
            }
            let desc = if is_en() {
                format!("Manual backup of System Env (HKLM, {} items)", values.len())
            } else {
                format!("手动备份系统级环境变量（HKLM，{} 项）", values.len())
            };
            let payload = BackupPayload::SystemEnvSnapshot {
                description: desc,
                values,
            };
            match storage.save_manual_backup(&payload) {
                Ok(entry) => {
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = if is_en() {
                        format!("System backup created: {}", entry.summary)
                    } else {
                        format!("已创建系统备份：{}", entry.summary)
                    };
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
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
                    message: tr("未找到对应的备份记录", "Backup record not found").to_string(),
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
                    let restore_res = {
                        let audited = AuditedEnvStore::for_gui(
                            env,
                            storage,
                            tr("预览恢复用户环境备份", "Preview User Backup Restore"),
                            false,
                            sec_ctx.current_waker(),
                        );
                        plan_restore_env_backup(&values, current.as_ref(), &audited)
                    };
                    match restore_res {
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
                    let audited = AuditedEnvStore::for_gui(
                        env,
                        storage,
                        tr("预览恢复系统环境备份", "Preview System Backup Restore"),
                        false,
                        sec_ctx.current_waker(),
                    );
                    let mut diffs = Vec::new();
                    for (norm, target_val) in &values {
                        let key_name = match target_val {
                            BaselineValue::Present(v) => v.name.clone(),
                            BaselineValue::Missing => norm.clone(),
                        };
                        let cur_val = audited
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
                    drop(audited);
                    send(WorkerEvent::RestorePreviewReady {
                        data: RestorePreviewData::SystemSnapshot {
                            description,
                            diffs,
                            values,
                        },
                    });
                }
                Ok(None) => send(WorkerEvent::Error {
                    message: tr("未找到对应的备份记录", "Backup record not found").to_string(),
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
            {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("恢复系统备份前读取快照", "Pre-Restore System Snapshot Read"),
                    false,
                    sec_ctx.current_waker(),
                );
                for (norm, target_val) in &values {
                    let key_name = match target_val {
                        BaselineValue::Present(v) => v.name.clone(),
                        BaselineValue::Missing => norm.clone(),
                    };
                    if let Ok(cur) = audited.read_system_value(&key_name) {
                        pre_backup_values.insert(norm.clone(), cur);
                    }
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
            let pre_desc = if is_en() {
                format!("Auto snapshot before restoring system backup ({})", description)
            } else {
                format!("恢复系统备份前自动快照（{}）", description)
            };
            let hist_summary = if is_en() {
                format!("Restored System Env backup: {}", description)
            } else {
                format!("恢复系统级环境备份：{}", description)
            };
            let notice = if is_en() {
                format!("Restored system backup: {}", description)
            } else {
                format!("已恢复系统级备份：{}", description)
            };
            let backup_payload = BackupPayload::SystemEnvSnapshot {
                description: pre_desc,
                values: pre_backup_values,
            };
            let entry = HistoryEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: chrono::Utc::now(),
                kind: HistoryActionKind::EnvRestore,
                summary: hist_summary,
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
            sec_ctx.audit_monitor.refresh_watch_filter(storage);

            let snapshot = build_snapshot(storage, env, sec_ctx);
            let views = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("恢复系统备份后刷新面板", "Refresh Env Panel After System Restore"),
                    true,
                    None,
                );
                build_env_views(&audited)
            };
            send(WorkerEvent::EnvViewsLoaded { views });
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(notice),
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
            let summary = Some(if is_en() {
                format!(
                    "Restored profile content from backup (v{}; active env unchanged until reapplied)",
                    from_revision
                )
            } else {
                format!(
                    "从历史备份（v{}）恢复方案内容（当前生效环境不变，需重新应用）",
                    from_revision
                )
            });
            match storage.update_profile_content(
                &profile_id,
                &raw_text,
                path_entries,
                HistoryActionKind::ProfileRestore,
                summary,
            ) {
                Ok(p) => {
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    let notice = if is_en() {
                        format!(
                            "Restored \"{}\" to v{} (reapply if active to update environment)",
                            p.name, p.revision
                        )
                    } else {
                        format!(
                            "已恢复方案「{}」的内容为 v{}（如方案已启用，请重新应用以更新环境变量）",
                            p.name, p.revision
                        )
                    };
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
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
            if let Some(lang) = settings.language {
                set_language(lang);
            }
            if sec_ctx.lockable_crypto.is_locked() {
                if let Err(e) = save_bootstrap_ui_prefs_for_key(
                    &sec_ctx.key_path,
                    BootstrapUiPrefs::from_app_settings(&settings),
                ) {
                    send(WorkerEvent::Error {
                        message: e,
                        open_window: false,
                    });
                    return;
                }
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: None,
                    broadcast_warning: None,
                    select_profile_id: None,
                });
                return;
            }
            if let Err(e) = set_launch_at_startup(settings.launch_at_startup) {
                send(WorkerEvent::Error {
                    message: e,
                    open_window: false,
                });
                return;
            }
            let prev_audit_meta = storage.load_env_audit_meta().unwrap_or_default();
            if let Err(e) = storage.save_settings(&settings) {
                send(WorkerEvent::Error {
                    message: e.to_string(),
                    open_window: false,
                });
            } else {
                let _ = save_bootstrap_ui_prefs_for_key(
                    &sec_ctx.key_path,
                    BootstrapUiPrefs::from_app_settings(&settings),
                );
                let engine_mode_changed = prev_audit_meta.enabled != settings.env_audit_enabled
                    || prev_audit_meta.sacl_offline != settings.env_audit_sacl_offline;
                if engine_mode_changed {
                    let waker_opt = sec_ctx.current_waker();
                    sec_ctx
                        .audit_monitor
                        .reconfigure(sec_ctx.storage_arc.clone(), waker_opt);
                } else {
                    sec_ctx.audit_monitor.refresh_watch_filter(storage);
                }
                send(build_audit_loaded_event(storage, sec_ctx));
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(tr("设置已保存", "Settings saved").to_string()),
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
                let msg = if is_en() {
                    format!(
                        "Value for {} exceeds 8,191 characters (currently {})",
                        key,
                        value.chars().count()
                    )
                } else {
                    format!(
                        "变量 {} 的值超过 8,191 字符限制（当前 {} 字符）",
                        key,
                        value.chars().count()
                    )
                };
                send(WorkerEvent::Error {
                    message: msg,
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

            let audited_edit = AuditedEnvStore::for_gui(
                env,
                storage,
                if is_en() {
                    format!("Pre-edit read of {} variable {}", scope.label(), key)
                } else {
                    format!("直接修改{}变量 {} 前读取原值", scope.label(), key)
                },
                false,
                sec_ctx.current_waker(),
            );
            let read_key = |k: &str| match scope {
                EnvScope::System => audited_edit
                    .read_system_value(k)
                    .unwrap_or(BaselineValue::Missing),
                EnvScope::User => audited_edit
                    .read_user_value(k)
                    .unwrap_or(BaselineValue::Missing),
            };
            let existing = read_key(&key);
            if !is_rename
                && matches!(
                    &existing,
                    BaselineValue::Present(cur)
                        if cur.reg_type == reg_val.reg_type && cur.raw_bytes == reg_val.raw_bytes
                )
            {
                drop(audited_edit);
                let snapshot = build_snapshot(storage, env, sec_ctx);
                let notice = if is_en() {
                    format!(
                        "{} variable {} unchanged; no write or backup performed",
                        scope.label(),
                        key
                    )
                } else {
                    format!("{}变量 {} 未发生变化，未写入也未备份", scope.label(), key)
                };
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(notice),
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
            drop(audited_edit);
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
            let summary = if is_en() {
                format!("Direct edit {} variable: {}", scope.label(), key)
            } else {
                format!("直接修改{}变量：{}", scope.label(), key)
            };
            let backup_desc = if is_en() {
                format!("{} (auto backup before edit)", summary)
            } else {
                format!("{}（修改前自动备份）", summary)
            };
            let (kind_tag, bkind, backup_payload) = match scope {
                EnvScope::System => (
                    "SystemEnvSnapshot",
                    BackupKind::SystemEnvSnapshot,
                    BackupPayload::SystemEnvSnapshot {
                        description: backup_desc,
                        values: before_values,
                    },
                ),
                EnvScope::User => (
                    "UserEnvSnapshot",
                    BackupKind::UserEnvSnapshot,
                    BackupPayload::UserEnvSnapshot {
                        description: backup_desc,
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
            sec_ctx.audit_monitor.refresh_watch_filter(storage);

            let snapshot = build_snapshot(storage, env, sec_ctx);
            let notice = if is_en() {
                format!(
                    "Saved {} variable: {} (previous value encrypted & backed up)",
                    scope.label(),
                    key
                )
            } else {
                format!("已写入{}变量：{}（已自动加密备份原值）", scope.label(), key)
            };
            let views = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("修改变量后刷新面板", "Refresh Env Panel After Direct Edit"),
                    true,
                    None,
                );
                build_env_views(&audited)
            };
            send(WorkerEvent::EnvViewsLoaded { views });
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(notice),
                broadcast_warning: broadcast_warning(&bcast),
                select_profile_id: None,
            });
        }
        WorkerCommand::DirectDeleteEnvVar { scope, key } => {
            let before_val = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    if is_en() {
                        format!("Pre-delete read of {} variable {}", scope.label(), key)
                    } else {
                        format!("直接删除{}变量 {} 前读取原值", scope.label(), key)
                    },
                    false,
                    sec_ctx.current_waker(),
                );
                match scope {
                    EnvScope::System => audited
                        .read_system_value(&key)
                        .unwrap_or(BaselineValue::Missing),
                    EnvScope::User => audited
                        .read_user_value(&key)
                        .unwrap_or(BaselineValue::Missing),
                }
            };
            if matches!(before_val, BaselineValue::Missing) {
                let snapshot = build_snapshot(storage, env, sec_ctx);
                let notice = if is_en() {
                    format!("{} variable {} does not exist", scope.label(), key)
                } else {
                    format!("{}变量 {} 不存在，无需删除或备份", scope.label(), key)
                };
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(notice),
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
            let summary = if is_en() {
                format!("Direct delete {} variable: {}", scope.label(), key)
            } else {
                format!("直接删除{}变量：{}", scope.label(), key)
            };
            let backup_desc = if is_en() {
                format!("{} (auto backup before delete)", summary)
            } else {
                format!("{}（删除前自动备份）", summary)
            };
            let (kind_tag, bkind, backup_payload) = match scope {
                EnvScope::System => (
                    "SystemEnvSnapshot",
                    BackupKind::SystemEnvSnapshot,
                    BackupPayload::SystemEnvSnapshot {
                        description: backup_desc,
                        values: before_values,
                    },
                ),
                EnvScope::User => (
                    "UserEnvSnapshot",
                    BackupKind::UserEnvSnapshot,
                    BackupPayload::UserEnvSnapshot {
                        description: backup_desc,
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
            sec_ctx.audit_monitor.refresh_watch_filter(storage);

            let snapshot = build_snapshot(storage, env, sec_ctx);
            let notice = if is_en() {
                format!(
                    "Deleted {} variable: {} (previous value encrypted & backed up)",
                    scope.label(),
                    key
                )
            } else {
                format!("已删除{}变量：{}（已自动加密备份原值）", scope.label(), key)
            };
            let views = {
                let audited = AuditedEnvStore::for_gui(
                    env,
                    storage,
                    tr("删除变量后刷新面板", "Refresh Env Panel After Direct Delete"),
                    true,
                    None,
                );
                build_env_views(&audited)
            };
            send(WorkerEvent::EnvViewsLoaded { views });
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(notice),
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
            let res = launch_verification_powershell(active_name.as_deref());
            let waker_opt = sec_ctx.current_waker();
            record_verification_terminal_env_read(
                storage,
                active_name.as_deref(),
                res.is_ok(),
                waker_opt.as_ref(),
            );
            if let Err(e) = res {
                send(WorkerEvent::Error {
                    message: e,
                    open_window: false,
                });
            }
        }
        WorkerCommand::LoadEnvAuditLogs { force_offline_sync } => {
            if force_offline_sync {
                let waker_opt = sec_ctx.current_waker();
                sec_ctx
                    .audit_monitor
                    .sync_offline_now(storage, false, waker_opt.as_ref());
            }
            send(build_audit_loaded_event(storage, sec_ctx));
        }
        WorkerCommand::SetEnvAuditPaused { paused } => {
            sec_ctx.audit_monitor.set_paused(paused);
            send(build_audit_loaded_event(storage, sec_ctx));
        }
        WorkerCommand::ClearEnvAuditLogs => match storage.clear_env_access_logs() {
            Ok(()) => {
                send(build_audit_loaded_event(storage, sec_ctx));
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(
                        tr(
                            "已清空 Env 被读审计记录",
                            "Cleared environment read audit logs",
                        )
                        .to_string(),
                    ),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
            }
            Err(e) => send(WorkerEvent::Error {
                message: e.to_string(),
                open_window: false,
            }),
        },
        WorkerCommand::CheckForUpdates => {}
        WorkerCommand::PollHardwareDeviceChange => {
            let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
            if let KeyProtectionMode::UsbHiddenVolume { ref key_id, .. } = cfg.mode {
                let found = find_usb_key_secret(key_id);
                if sec_ctx.lockable_crypto.is_locked() {
                    if let Some(found_usb) = found {
                        match unlock_with_usb_secret(
                            &sec_ctx.key_path,
                            &*found_usb.secret,
                            sec_ctx.dpapi.clone(),
                        ) {
                            Ok(pqc) => {
                                sec_ctx.lockable_crypto.unlock(Arc::new(pqc));
                                sec_ctx.rebind_usb_grace = false;
                                let (rec_notice, bwarn) =
                                    run_post_unlock_initialization(storage, env, sec_ctx, false);
                                let base_msg = tr(
                                    "检测到 U 盘硬件钥匙，已自动解锁",
                                    "USB hardware key detected; unlocked automatically",
                                );
                                let notice = match rec_notice {
                                    Some(rn) => format!("{} · {}", base_msg, rn),
                                    None => base_msg.to_string(),
                                };
                                let snapshot = build_snapshot(storage, env, sec_ctx);
                                send(WorkerEvent::StateUpdated {
                                    snapshot,
                                    notice: Some(notice),
                                    broadcast_warning: bwarn,
                                    select_profile_id: None,
                                });
                                return;
                            }
                            Err(e) => {
                                send(WorkerEvent::SecurityError {
                                    target: SecurityErrorTarget::LockScreen,
                                    message: e,
                                });
                            }
                        }
                    }
                } else if found.is_none() && !sec_ctx.rebind_usb_grace {
                    sec_ctx.lockable_crypto.lock();
                    notify_tray_locked(sec_ctx);
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(
                            tr(
                                "U 盘硬件钥匙已拔出，应用已锁定",
                                "USB hardware key removed; application locked",
                            )
                            .to_string(),
                        ),
                        broadcast_warning: None,
                        select_profile_id: None,
                    });
                    return;
                } else if found.is_some() {
                    sec_ctx.rebind_usb_grace = false;
                }
            }

            // No lock/unlock state transition: refresh detected USB volumes cleanly without
            // interrupting active workspace editors or diff review.
            let detected_usb_hidden_volumes = list_usb_hidden_volumes();
            let usb_connected_volume = match &cfg.mode {
                KeyProtectionMode::UsbHiddenVolume { key_id, .. } => {
                    find_usb_key_secret(key_id).map(|f| f.volume_guid_path)
                }
                _ => None,
            };
            send(WorkerEvent::UsbVolumesRefreshed {
                usb_connected_volume,
                detected_usb_hidden_volumes,
            });
        }
        WorkerCommand::UnlockWithMasterPassword { password } => {
            let mut pwd = Zeroizing::new(password);
            match unlock_with_master_password(&sec_ctx.key_path, &pwd, sec_ctx.dpapi.clone()) {
                Ok((pqc, session_key)) => {
                    pwd.clear();
                    let _ = save_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT, &session_key);
                    sec_ctx.lockable_crypto.unlock(Arc::new(pqc));
                    sec_ctx.rebind_usb_grace = false;
                    let (rec_notice, bwarn) =
                        run_post_unlock_initialization(storage, env, sec_ctx, false);
                    let notice = rec_notice.unwrap_or_else(|| {
                        tr("主密码验证成功，已解锁", "Master password verified; unlocked")
                            .to_string()
                    });
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(notice),
                        broadcast_warning: bwarn,
                        select_profile_id: None,
                    });
                }
                Err(e) => {
                    pwd.clear();
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::LockScreen,
                        message: e,
                    });
                }
            }
        }
        WorkerCommand::ManualLockSession => {
            clear_volatile_session_keys();
            sec_ctx.rebind_usb_grace = false;
            sec_ctx.lockable_crypto.lock();
            notify_tray_locked(sec_ctx);
            let snapshot = build_snapshot(storage, env, sec_ctx);
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(
                    tr(
                        "已手动锁定，需重新验证解锁",
                        "Session locked manually; re-verification required",
                    )
                    .to_string(),
                ),
                broadcast_warning: None,
                select_profile_id: None,
            });
        }
        WorkerCommand::AutoLockOnSessionChange => {
            clear_volatile_session_keys();
            let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
            let should_lock = (matches!(cfg.mode, KeyProtectionMode::MasterPassword { .. })
                && !sec_ctx.lockable_crypto.is_locked())
                || sec_ctx.rebind_usb_grace;
            if should_lock {
                sec_ctx.rebind_usb_grace = false;
                sec_ctx.lockable_crypto.lock();
                notify_tray_locked(sec_ctx);
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(
                        tr(
                            "检测到电脑锁屏或会话切换，已自动锁定",
                            "Locked automatically due to Windows session lock or sign-out",
                        )
                        .to_string(),
                    ),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
            } else if sec_ctx.lockable_crypto.is_locked() {
                notify_tray_locked(sec_ctx);
            }
        }
        WorkerCommand::UnlockWithRecoveryCode {
            recovery_code,
            reset_to_dpapi,
        } => {
            let code_zero = Zeroizing::new(recovery_code);
            let pqc = match unlock_with_recovery_code(
                &sec_ctx.key_path,
                &code_zero,
                sec_ctx.dpapi.clone(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::UsbRecoveryDialog,
                        message: e,
                    });
                    return;
                }
            };

            if reset_to_dpapi {
                let keypair_bytes = pqc.to_keypair_bytes();
                let ui_prefs = current_bootstrap_ui_prefs(storage, sec_ctx);
                match configure_dpapi_mode(
                    &sec_ctx.key_path,
                    Some(&keypair_bytes),
                    Some(ui_prefs),
                    sec_ctx.dpapi.clone(),
                ) {
                    Ok((dpapi_pqc, _)) => {
                        clear_volatile_session_keys();
                        sec_ctx.rebind_usb_grace = false;
                        sec_ctx.lockable_crypto.unlock(Arc::new(dpapi_pqc));
                        let (_, bwarn) =
                            run_post_unlock_initialization(storage, env, sec_ctx, false);
                        send(WorkerEvent::RecoveryUnlockSucceeded {
                            open_usb_rebind_wizard: false,
                        });
                        let snapshot = build_snapshot(storage, env, sec_ctx);
                        send(WorkerEvent::StateUpdated {
                            snapshot,
                            notice: Some(
                                tr(
                                    "已通过应急恢复码解锁，并回退至系统默认 DPAPI 模式",
                                    "Unlocked with emergency recovery code and reverted to default DPAPI mode",
                                )
                                .to_string(),
                            ),
                            broadcast_warning: bwarn,
                            select_profile_id: None,
                        });
                    }
                    Err(e) => send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::UsbRecoveryDialog,
                        message: e,
                    }),
                }
            } else {
                sec_ctx.rebind_usb_grace = true;
                sec_ctx.lockable_crypto.unlock(Arc::new(pqc));
                let (_, bwarn) = run_post_unlock_initialization(storage, env, sec_ctx, false);
                send(WorkerEvent::RecoveryUnlockSucceeded {
                    open_usb_rebind_wizard: true,
                });
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(
                        tr(
                            "应急恢复码验证通过，请插入新 U 盘完成换绑",
                            "Recovery code verified. Insert a new USB drive to bind.",
                        )
                        .to_string(),
                    ),
                    broadcast_warning: bwarn,
                    select_profile_id: None,
                });
            }
        }
        WorkerCommand::SwitchToDpapiMode => {
            let keypair_bytes = match sec_ctx.lockable_crypto.export_keypair_bytes() {
                Ok(b) => b,
                Err(e) => {
                    send(WorkerEvent::Error {
                        message: e,
                        open_window: false,
                    });
                    return;
                }
            };
            let ui_prefs = current_bootstrap_ui_prefs(storage, sec_ctx);
            match configure_dpapi_mode(
                &sec_ctx.key_path,
                Some(&keypair_bytes),
                Some(ui_prefs),
                sec_ctx.dpapi.clone(),
            ) {
                Ok((pqc, _)) => {
                    clear_volatile_session_keys();
                    sec_ctx.rebind_usb_grace = false;
                    sec_ctx.lockable_crypto.unlock(Arc::new(pqc));
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(
                            tr(
                                "已切回系统默认 DPAPI 加密模式",
                                "Switched back to default Windows DPAPI protection mode",
                            )
                            .to_string(),
                        ),
                        broadcast_warning: None,
                        select_profile_id: None,
                    });
                }
                Err(e) => send(WorkerEvent::Error {
                    message: e,
                    open_window: false,
                }),
            }
        }
        WorkerCommand::SwitchToMasterPasswordMode { password, hint } => {
            let pwd = Zeroizing::new(password);
            if pwd.chars().count() < MIN_MASTER_PASSWORD_CHARS {
                send(WorkerEvent::SecurityError {
                    target: SecurityErrorTarget::MasterPasswordDialog,
                    message: tr(
                        "主密码长度至少需要 6 个字符",
                        "Master password must be at least 6 characters",
                    )
                    .to_string(),
                });
                return;
            }
            let keypair_bytes = match sec_ctx.lockable_crypto.export_keypair_bytes() {
                Ok(b) => b,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::MasterPasswordDialog,
                        message: e,
                    });
                    return;
                }
            };
            let ui_prefs = current_bootstrap_ui_prefs(storage, sec_ctx);
            match configure_master_password_mode(
                &sec_ctx.key_path,
                Some(&keypair_bytes),
                &pwd,
                hint,
                Some(ui_prefs),
                sec_ctx.dpapi.clone(),
            ) {
                Ok(out) => {
                    let _ =
                        save_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT, &out.session_key);
                    sec_ctx.rebind_usb_grace = false;
                    sec_ctx.lockable_crypto.unlock(Arc::new(out.pqc));
                    send(WorkerEvent::MasterPasswordConfigured);
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(
                            tr(
                                "已启用主密码保护（电脑锁屏、睡眠、切换用户、注销重启或手动锁定后需验证）",
                                "Master Password protection enabled (required after screen lock, sleep, user switch, sign-out, or manual lock)",
                            )
                            .to_string(),
                        ),
                        broadcast_warning: None,
                        select_profile_id: None,
                    });
                }
                Err(e) => send(WorkerEvent::SecurityError {
                    target: SecurityErrorTarget::MasterPasswordDialog,
                    message: e,
                }),
            }
        }
        WorkerCommand::ScanUsbDisks => {
            let detected_usb_hidden_volumes = list_usb_hidden_volumes();
            let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
            let usb_connected_volume = match &cfg.mode {
                KeyProtectionMode::UsbHiddenVolume { key_id, .. } => {
                    find_usb_key_secret(key_id).map(|f| f.volume_guid_path)
                }
                _ => None,
            };
            send(WorkerEvent::UsbVolumesRefreshed {
                usb_connected_volume,
                detected_usb_hidden_volumes,
            });
            send(WorkerEvent::UsbDisksLoaded(list_usb_disks()));
        }
        WorkerCommand::ProvisionAndBindUsbKey {
            disk,
            allow_repartition_wipe,
        } => {
            // Strict safety sequence:
            // 1. Export unlocked keypair in memory & generate fresh `(key_id, usb_secret)`.
            let keypair_bytes = match sec_ctx.lockable_crypto.export_keypair_bytes() {
                Ok(b) => b,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::UsbWizardDialog,
                        message: e,
                    });
                    return;
                }
            };
            let (key_id, usb_secret) = match generate_usb_key_material() {
                Ok(m) => m,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::UsbWizardDialog,
                        message: e,
                    });
                    return;
                }
            };

            // 2. Provision USB hidden volume FIRST (UAC runs here; if user cancels UAC, local key file is untouched).
            let volume_guid_path = match provision_and_write_usb_key(
                &disk,
                allow_repartition_wipe,
                &key_id,
                &usb_secret,
            ) {
                Ok(v) => v,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::UsbWizardDialog,
                        message: e,
                    });
                    return;
                }
            };

            // 3. Read-back verification on the USB hidden volume before modifying local `pqc_master.key`.
            let verified = find_usb_key_secret(&key_id)
                .filter(|found| &*found.secret == &*usb_secret)
                .or_else(|| {
                    read_usb_secret_from_volume_or_scan(&volume_guid_path, &key_id)
                        .filter(|sec| &**sec == &*usb_secret)
                        .map(|secret| crate::platform::usb::FoundUsbKeySecret {
                            volume_guid_path: volume_guid_path.clone(),
                            volume_label: None,
                            mount_points: Vec::new(),
                            secret,
                            has_transfer_bundle: false,
                            transfer_bundle_path: None,
                        })
                });
            if verified.is_none() {
                send(WorkerEvent::SecurityError {
                    target: SecurityErrorTarget::UsbWizardDialog,
                    message: tr(
                        "U 盘隐藏卷密钥回读校验未通过，为保护数据安全未修改本机主密钥",
                        "USB hidden volume key read-back verification failed; local master key was left unchanged for safety",
                    )
                    .to_string(),
                });
                return;
            }

            // 4. Atomically commit local `pqc_master.key` + `key_guard.json` and clear volatile session keys.
            let ui_prefs = current_bootstrap_ui_prefs(storage, sec_ctx);
            match configure_usb_hidden_volume_mode(
                &sec_ctx.key_path,
                Some(&keypair_bytes),
                UsbKeyBinding::BindExisting {
                    key_id: &key_id,
                    usb_secret: &*usb_secret,
                },
                Some(disk.friendly_name.clone()),
                Some(ui_prefs),
                sec_ctx.dpapi.clone(),
            ) {
                Ok(out) => {
                    clear_volatile_session_keys();
                    sec_ctx.rebind_usb_grace = false;
                    let formatted_key_id = out.formatted_key_id();
                    let recovery_code = (*out.recovery_code).clone();
                    sec_ctx.lockable_crypto.unlock(Arc::new(out.pqc));
                    send(WorkerEvent::UsbKeyProvisioned {
                        formatted_key_id: formatted_key_id.clone(),
                        recovery_code,
                        volume_guid_path,
                    });
                    let snapshot = build_snapshot(storage, env, sec_ctx);
                    send(WorkerEvent::StateUpdated {
                        snapshot,
                        notice: Some(if is_en() {
                            format!(
                                "Bound to USB hidden volume key ({}); unplugging locks automatically",
                                formatted_key_id
                            )
                        } else {
                            format!(
                                "已绑定 U 盘隐藏分区硬件钥匙（{}），拔出即自动锁定",
                                formatted_key_id
                            )
                        }),
                        broadcast_warning: None,
                        select_profile_id: None,
                    });
                }
                Err(e) => send(WorkerEvent::SecurityError {
                    target: SecurityErrorTarget::UsbWizardDialog,
                    message: e,
                }),
            }
        }
        WorkerCommand::ExportTransferBundle {
            passphrase,
            include_profiles,
            to_usb_hidden_volume,
            file_path,
        } => {
            let pass_zero = Zeroizing::new(passphrase);
            if pass_zero.chars().count() < MIN_MASTER_PASSWORD_CHARS {
                send(WorkerEvent::SecurityError {
                    target: SecurityErrorTarget::KeyTransferExport,
                    message: tr(
                        "传输加密口令至少需要 6 个字符",
                        "Transfer passphrase must be at least 6 characters",
                    )
                    .to_string(),
                });
                return;
            }
            let keypair_bytes = match sec_ctx.lockable_crypto.export_keypair_bytes() {
                Ok(b) => b,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::KeyTransferExport,
                        message: e,
                    });
                    return;
                }
            };
            let profiles_snapshot = if include_profiles {
                match storage.list_profiles() {
                    Ok(list) => Some(list),
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferExport,
                            message: e.to_string(),
                        });
                        return;
                    }
                }
            } else {
                None
            };

            if to_usb_hidden_volume {
                let cfg = load_key_guard_config_for_key(&sec_ctx.key_path).unwrap_or_default();
                let target_usb = match &cfg.mode {
                    KeyProtectionMode::UsbHiddenVolume { key_id, .. } => find_usb_key_secret(key_id)
                        .map(|f| (f.volume_guid_path, normalize_key_id(key_id), f.secret)),
                    _ => None,
                }
                .or_else(|| {
                    for vol in list_usb_hidden_volumes() {
                        for kid in &vol.key_ids {
                            if let Some(sec) =
                                read_usb_secret_from_volume_or_scan(&vol.volume_guid_path, kid)
                            {
                                return Some((vol.volume_guid_path.clone(), kid.clone(), sec));
                            }
                        }
                    }
                    None
                })
                .or_else(|| {
                    let first_vol = list_usb_hidden_volumes().into_iter().next()?;
                    let (new_kid, new_sec) = generate_usb_key_material().ok()?;
                    write_usb_key_slot(&first_vol.volume_guid_path, &new_kid, &new_sec).ok()?;
                    Some((first_vol.volume_guid_path, new_kid, new_sec))
                });

                let Some((vol_guid, norm_kid, usb_sec)) = target_usb else {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::KeyTransferExport,
                        message: tr(
                            "未检测到已连接的 U 盘隐藏卷，请先插入 SwitchEnv 钥匙 U 盘或选择导出为 .swenvkey 文件",
                            "No attached USB hidden volume detected. Insert a SwitchEnv key USB drive or export as a .swenvkey file.",
                        )
                        .to_string(),
                    });
                    return;
                };

                let bundle_bytes = match create_transfer_bundle(
                    &keypair_bytes,
                    &pass_zero,
                    Some(&usb_sec[..]),
                    profiles_snapshot,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferExport,
                            message: e,
                        });
                        return;
                    }
                };
                match write_usb_transfer_bundle(&vol_guid, &norm_kid, &bundle_bytes) {
                    Ok(written_path) => {
                        let disp = written_path.display().to_string();
                        send(WorkerEvent::TransferBundleExported {
                            target_display: disp.clone(),
                        });
                        let snapshot = build_snapshot(storage, env, sec_ctx);
                        send(WorkerEvent::StateUpdated {
                            snapshot,
                            notice: Some(if is_en() {
                                format!(
                                    "Encrypted transfer bundle written to USB hidden volume ({})",
                                    crate::storage::key_guard::format_usb_key_id(&norm_kid)
                                )
                            } else {
                                format!(
                                    "已将加密迁移包写入 U 盘隐藏卷（Key ID: {}）",
                                    crate::storage::key_guard::format_usb_key_id(&norm_kid)
                                )
                            }),
                            broadcast_warning: None,
                            select_profile_id: None,
                        });
                    }
                    Err(e) => send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::KeyTransferExport,
                        message: e,
                    }),
                }
            } else {
                let Some(dest) = file_path else {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::KeyTransferExport,
                        message: tr(
                            "请选择密钥迁移包保存路径",
                            "Please select a destination path for the transfer bundle",
                        )
                        .to_string(),
                    });
                    return;
                };
                let bundle_bytes = match create_transfer_bundle(
                    &keypair_bytes,
                    &pass_zero,
                    None,
                    profiles_snapshot,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferExport,
                            message: e,
                        });
                        return;
                    }
                };
                if let Err(e) = std::fs::write(&dest, &bundle_bytes) {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::KeyTransferExport,
                        message: if is_en() {
                            format!("Failed to write transfer bundle file: {}", e)
                        } else {
                            format!("写入密钥迁移包文件失败：{}", e)
                        },
                    });
                    return;
                }
                let disp = dest.display().to_string();
                send(WorkerEvent::TransferBundleExported {
                    target_display: disp.clone(),
                });
                let snapshot = build_snapshot(storage, env, sec_ctx);
                send(WorkerEvent::StateUpdated {
                    snapshot,
                    notice: Some(if is_en() {
                        format!("Exported encrypted transfer bundle to {}", disp)
                    } else {
                        format!("已导出加密密钥迁移包至 {}", disp)
                    }),
                    broadcast_warning: None,
                    select_profile_id: None,
                });
            }
        }
        WorkerCommand::ImportTransferBundle {
            from_usb,
            file_path,
            passphrase,
            target_mode,
            delete_usb_bundle_after,
        } => {
            let pass_zero = Zeroizing::new(passphrase);
            let bundle_bytes = if let Some((ref vol_guid, ref kid)) = from_usb {
                match read_usb_transfer_bundle(vol_guid, kid) {
                    Ok(b) => b,
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferImport,
                            message: e,
                        });
                        return;
                    }
                }
            } else if let Some(ref path) = file_path {
                match std::fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferImport,
                            message: if is_en() {
                                format!("Failed to read transfer bundle file: {}", e)
                            } else {
                                format!("读取密钥迁移包文件失败：{}", e)
                            },
                        });
                        return;
                    }
                }
            } else {
                send(WorkerEvent::SecurityError {
                    target: SecurityErrorTarget::KeyTransferImport,
                    message: tr(
                        "请选择要导入的 U 盘迁移包或 .swenvkey 文件",
                        "Please select a USB transfer bundle or .swenvkey file to import",
                    )
                    .to_string(),
                });
                return;
            };

            let meta = match inspect_transfer_bundle(&bundle_bytes) {
                Ok(m) => m,
                Err(e) => {
                    send(WorkerEvent::SecurityError {
                        target: SecurityErrorTarget::KeyTransferImport,
                        message: e,
                    });
                    return;
                }
            };

            let opened = if meta.requires_usb_secret {
                let mut primary_secret: Option<Zeroizing<[u8; 32]>> = None;
                if let Some((ref vol_guid, ref kid)) = from_usb {
                    primary_secret = read_usb_secret_from_volume_or_scan(vol_guid, kid);
                } else if let Some(ref path) = file_path {
                    if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                        let lower = fname.to_ascii_lowercase();
                        if lower.starts_with("transfer_") && lower.ends_with(".swenvkey") {
                            let kid = &fname[9..fname.len() - 9];
                            primary_secret = find_usb_key_secret(kid).map(|f| f.secret);
                        }
                    }
                }

                if let Some(ref sec) = primary_secret {
                    match open_transfer_bundle(&bundle_bytes, &pass_zero, Some(&sec[..])) {
                        Ok(o) => o,
                        Err(e) => {
                            send(WorkerEvent::SecurityError {
                                target: SecurityErrorTarget::KeyTransferImport,
                                message: e,
                            });
                            return;
                        }
                    }
                } else {
                    // Fallback: scan attached USB hidden volumes for a matching key slot.
                    let mut fallback_opened = None;
                    for vol in list_usb_hidden_volumes() {
                        for kid in &vol.key_ids {
                            if let Some(sec) =
                                read_usb_secret_from_volume_or_scan(&vol.volume_guid_path, kid)
                            {
                                if let Ok(o) =
                                    open_transfer_bundle(&bundle_bytes, &pass_zero, Some(&sec[..]))
                                {
                                    fallback_opened = Some(o);
                                    break;
                                }
                            }
                        }
                        if fallback_opened.is_some() {
                            break;
                        }
                    }
                    match fallback_opened {
                        Some(o) => o,
                        None => {
                            let err = open_transfer_bundle(&bundle_bytes, &pass_zero, None)
                                .err()
                                .unwrap_or_else(|| {
                                    tr(
                                        "未找到与迁移包匹配的 U 盘隐藏分区密钥",
                                        "Matching USB hidden volume key not found",
                                    )
                                    .to_string()
                                });
                            send(WorkerEvent::SecurityError {
                                target: SecurityErrorTarget::KeyTransferImport,
                                message: err,
                            });
                            return;
                        }
                    }
                }
            } else {
                match open_transfer_bundle(&bundle_bytes, &pass_zero, None) {
                    Ok(o) => o,
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferImport,
                            message: e,
                        });
                        return;
                    }
                }
            };

            let ui_prefs = current_bootstrap_ui_prefs(storage, sec_ctx);
            let preserved_settings = if !sec_ctx.lockable_crypto.is_locked() {
                storage.load_settings().ok()
            } else {
                None
            }
            .or_else(|| {
                Some(AppSettings {
                    language: ui_prefs.language,
                    appearance: ui_prefs.appearance,
                    run_as_admin: ui_prefs.run_as_admin,
                    ..AppSettings::default()
                })
            });
            let mut recovery_info: Option<(String, String, String)> = None;

            let new_pqc = match target_mode {
                ImportTargetSecurityMode::Dpapi => match configure_dpapi_mode(
                    &sec_ctx.key_path,
                    Some(&opened.keypair_bytes),
                    Some(ui_prefs),
                    sec_ctx.dpapi.clone(),
                ) {
                    Ok((pqc, _)) => {
                        clear_volatile_session_keys();
                        pqc
                    }
                    Err(e) => {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferImport,
                            message: e,
                        });
                        return;
                    }
                },
                ImportTargetSecurityMode::MasterPassword { password, hint } => {
                    let pwd = Zeroizing::new(password);
                    if pwd.chars().count() < MIN_MASTER_PASSWORD_CHARS {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferImport,
                            message: tr(
                                "本机主密码长度至少需要 6 个字符",
                                "Local master password must be at least 6 characters",
                            )
                            .to_string(),
                        });
                        return;
                    }
                    match configure_master_password_mode(
                        &sec_ctx.key_path,
                        Some(&opened.keypair_bytes),
                        &pwd,
                        hint,
                        Some(ui_prefs),
                        sec_ctx.dpapi.clone(),
                    ) {
                        Ok(out) => {
                            let _ = save_volatile_session_key(
                                DEFAULT_VOLATILE_SESSION_SLOT,
                                &out.session_key,
                            );
                            out.pqc
                        }
                        Err(e) => {
                            send(WorkerEvent::SecurityError {
                                target: SecurityErrorTarget::KeyTransferImport,
                                message: e,
                            });
                            return;
                        }
                    }
                }
                ImportTargetSecurityMode::BindCurrentUsb {
                    volume_guid_path,
                    key_id,
                    device_label,
                } => {
                    let resolved_usb = match (volume_guid_path.as_deref(), key_id.as_deref()) {
                        (Some(v), Some(k)) => read_usb_secret_from_volume_or_scan(v, k)
                            .map(|sec| (v.to_string(), normalize_key_id(k), sec)),
                        _ => None,
                    }
                    .or_else(|| {
                        let (ref v, ref k) = from_usb.as_ref()?;
                        read_usb_secret_from_volume_or_scan(v, k)
                            .map(|sec| (v.clone(), normalize_key_id(k), sec))
                    })
                    .or_else(|| {
                        for vol in list_usb_hidden_volumes() {
                            for kid in &vol.key_ids {
                                if let Some(sec) =
                                    read_usb_secret_from_volume_or_scan(&vol.volume_guid_path, kid)
                                {
                                    return Some((vol.volume_guid_path.clone(), kid.clone(), sec));
                                }
                            }
                        }
                        None
                    })
                    .or_else(|| {
                        let first_vol = list_usb_hidden_volumes().into_iter().next()?;
                        let (new_kid, new_sec) = generate_usb_key_material().ok()?;
                        write_usb_key_slot(&first_vol.volume_guid_path, &new_kid, &new_sec).ok()?;
                        Some((first_vol.volume_guid_path, new_kid, new_sec))
                    });

                    let Some((bound_vol, bound_kid, bound_sec)) = resolved_usb else {
                        send(WorkerEvent::SecurityError {
                            target: SecurityErrorTarget::KeyTransferImport,
                            message: tr(
                                "未检测到可绑定的 U 盘隐藏卷，请先插入钥匙 U 盘或选择主密码/DPAPI 模式",
                                "No attachable USB hidden volume detected. Insert the key USB drive or choose Master Password / DPAPI.",
                            )
                            .to_string(),
                        });
                        return;
                    };

                    match configure_usb_hidden_volume_mode(
                        &sec_ctx.key_path,
                        Some(&opened.keypair_bytes),
                        UsbKeyBinding::BindExisting {
                            key_id: &bound_kid,
                            usb_secret: &*bound_sec,
                        },
                        device_label,
                        Some(ui_prefs),
                        sec_ctx.dpapi.clone(),
                    ) {
                        Ok(out) => {
                            clear_volatile_session_keys();
                            recovery_info = Some((
                                out.formatted_key_id(),
                                (*out.recovery_code).clone(),
                                bound_vol,
                            ));
                            out.pqc
                        }
                        Err(e) => {
                            send(WorkerEvent::SecurityError {
                                target: SecurityErrorTarget::KeyTransferImport,
                                message: e,
                            });
                            return;
                        }
                    }
                }
            };

            sec_ctx.rebind_usb_grace = false;
            sec_ctx.lockable_crypto.unlock(Arc::new(new_pqc));
            let _ = storage.reconcile_after_key_import(preserved_settings.as_ref());
            storage.clear_read_only_error();

            let mut imported_profiles = 0usize;
            if let Some(ref profiles) = opened.profiles_snapshot {
                if !profiles.is_empty() {
                    match storage.import_profiles_snapshot(profiles, true) {
                        Ok(cnt) => imported_profiles = cnt,
                        Err(e) => {
                            send(WorkerEvent::SecurityError {
                                target: SecurityErrorTarget::KeyTransferImport,
                                message: e.to_string(),
                            });
                            return;
                        }
                    }
                }
            }

            let (_, bwarn) = run_post_unlock_initialization(storage, env, sec_ctx, false);

            if delete_usb_bundle_after {
                if let Some((ref vol_guid, ref kid)) = from_usb {
                    let _ = delete_usb_transfer_bundle(vol_guid, kid);
                }
            }

            send(WorkerEvent::TransferBundleImported {
                imported_profiles,
                recovery_info,
            });
            let snapshot = build_snapshot(storage, env, sec_ctx);
            let notice = if imported_profiles > 0 {
                if is_en() {
                    format!(
                        "Key paired & imported {} encrypted profile(s)",
                        imported_profiles
                    )
                } else {
                    format!("密钥配对完成，已同步导入 {} 个加密方案", imported_profiles)
                }
            } else {
                tr("跨电脑主密钥导入并配对成功", "Cross-PC master key imported and paired")
                    .to_string()
            };
            send(WorkerEvent::StateUpdated {
                snapshot,
                notice: Some(notice),
                broadcast_warning: bwarn,
                select_profile_id: None,
            });
        }
    }
}
