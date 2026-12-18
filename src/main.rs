#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::Path;
use std::sync::mpsc;
use std::sync::Arc;
use switchenv::i18n::{detect_system_language, is_en, set_language, tr};
use switchenv::platform::env_monitor::run_elevated_env_audit_helper_cli;
use switchenv::platform::usb::{
    find_usb_key_secret, load_volatile_session_key, run_elevated_usb_provision_cli,
    DEFAULT_VOLATILE_SESSION_SLOT,
};
use switchenv::platform::windows::{
    acquire_single_instance, is_process_elevated, relaunch_as_admin, DpapiCrypto, WindowsEnvStore,
    WindowsPathInspector, WindowsTray,
};
use switchenv::platform::{TrayEvent, TrayStateSnapshot};
use switchenv::storage::key_guard::{
    load_key_guard_config_for_key, save_bootstrap_ui_prefs_for_key, unlock_or_create_dpapi,
    unlock_with_session_key, unlock_with_usb_secret, BootstrapUiPrefs, KeyProtectionMode,
    LockableCrypto,
};
use switchenv::storage::pqc::PqcEnvelopeCrypto;
use switchenv::storage::{CryptoProvider, Storage};
use switchenv::ui::{build_window_options, SwitchEnvApp};
use switchenv::worker::{WorkerCommand, WorkerHandle};

fn main() {
    // 0. Detect initial language from system region/locale before any startup messages.
    let system_lang = detect_system_language();
    set_language(system_lang);

    // 0.1 Internal elevated USB hidden-partition provisioning entrypoint
    //     (must execute before single-instance guard and database initialization).
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--usb-provision") {
        let (Some(req_arg), Some(res_arg)) = (args.get(pos + 1), args.get(pos + 2)) else {
            eprintln!("Usage: switchenv --usb-provision <req_path> <res_path>");
            std::process::exit(1);
        };
        match run_elevated_usb_provision_cli(Path::new(req_arg), Path::new(res_arg)) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("USB provision error: {}", e);
                std::process::exit(1);
            }
        }
    }
    if let Some(pos) = args.iter().position(|a| a == "--env-audit-helper") {
        let (Some(req_arg), Some(res_arg)) = (args.get(pos + 1), args.get(pos + 2)) else {
            eprintln!("Usage: switchenv --env-audit-helper <req_path> <res_path>");
            std::process::exit(1);
        };
        match run_elevated_env_audit_helper_cli(Path::new(req_arg), Path::new(res_arg)) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Env audit helper error: {}", e);
                std::process::exit(1);
            }
        }
    }

    // 1. Locate local app data paths and load plaintext bootstrap config (`key_guard.json`
    //    reconciled with `pqc_master.key` header) so language and UAC auto-elevation work
    //    even before `switchenv.db` is unlocked.
    let db_path = Storage::default_db_path().expect("Failed to locate local app data directory");
    let key_path =
        PqcEnvelopeCrypto::default_key_path().expect("Failed to locate PQC master key directory");

    let guard_cfg = load_key_guard_config_for_key(&key_path).unwrap_or_default();
    if let Some(saved_lang) = guard_cfg.ui_prefs.language {
        set_language(saved_lang);
    }

    let skip_elevate = args.iter().any(|a| a == "--no-elevate");
    if guard_cfg.ui_prefs.run_as_admin && !is_process_elevated() && !skip_elevate {
        if relaunch_as_admin().is_ok() {
            return;
        }
    }

    // 2. Non-interactively initialize `LockableCrypto` according to active `KeyProtectionMode`.
    //    Never panic when MasterPassword session expired or USB hardware key is unplugged;
    //    boot cleanly into locked UI state instead.
    let dpapi: Arc<dyn CryptoProvider> = Arc::new(DpapiCrypto);
    let lockable_crypto = match &guard_cfg.mode {
        KeyProtectionMode::Dpapi => match unlock_or_create_dpapi(&key_path, dpapi.clone()) {
            Ok(pqc) => Arc::new(LockableCrypto::new_unlocked(Arc::new(pqc))),
            Err(e) => {
                eprintln!("DPAPI master key unlock warning: {}", e);
                Arc::new(LockableCrypto::new_locked())
            }
        },
        KeyProtectionMode::MasterPassword { .. } => {
            let unlocked = load_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT).and_then(
                |session_key| unlock_with_session_key(&key_path, &session_key, dpapi.clone()).ok(),
            );
            match unlocked {
                Some(pqc) => Arc::new(LockableCrypto::new_unlocked(Arc::new(pqc))),
                None => Arc::new(LockableCrypto::new_locked()),
            }
        }
        KeyProtectionMode::UsbHiddenVolume { key_id, .. } => {
            let unlocked = find_usb_key_secret(key_id).and_then(|found| {
                unlock_with_usb_secret(&key_path, &*found.secret, dpapi.clone()).ok()
            });
            match unlocked {
                Some(pqc) => Arc::new(LockableCrypto::new_unlocked(Arc::new(pqc))),
                None => Arc::new(LockableCrypto::new_locked()),
            }
        }
    };

    // 3. Mount SQLite database with `LockableCrypto` and sync settings when unlocked.
    let storage = Arc::new(
        Storage::open_path(&db_path, lockable_crypto.clone()).expect("Failed to open local DB"),
    );

    if !lockable_crypto.is_locked() {
        if let Ok(mut settings) = storage.load_settings() {
            let lang = match settings.language {
                Some(saved) => saved,
                None => {
                    let initial = guard_cfg.ui_prefs.language.unwrap_or(system_lang);
                    settings.language = Some(initial);
                    let _ = storage.save_settings(&settings);
                    initial
                }
            };
            set_language(lang);
            let _ = save_bootstrap_ui_prefs_for_key(
                &key_path,
                BootstrapUiPrefs::from_app_settings(&settings),
            );

            if settings.run_as_admin && !is_process_elevated() && !skip_elevate {
                if relaunch_as_admin().is_ok() {
                    return;
                }
            }
        }
    }

    // 4. Per-user single-instance guard; second instance activates existing window and exits.
    let _instance_guard = match acquire_single_instance() {
        Ok(Some(guard)) => guard,
        Ok(None) => return,
        Err(e) => {
            eprintln!("Single-instance check warning: {}", e);
            return;
        }
    };

    // 5. Create Windows platform environment & Path inspector and spawn serial worker.
    let env_store = Arc::new(WindowsEnvStore::production());
    let path_inspector = Arc::new(WindowsPathInspector);
    let key_path_for_tray = key_path.clone();
    let worker = WorkerHandle::spawn(
        storage,
        env_store,
        path_inspector,
        key_path,
        dpapi,
        lockable_crypto,
    );

    // 6. Start system tray (degrade gracefully if tray init fails per PRD).
    let (tray_tx, tray_rx) = mpsc::channel::<TrayEvent>();
    let (tray, tray_warning) = match WindowsTray::start(tray_tx) {
        Ok(t) => (Some(Arc::new(t)), None),
        Err(e) => (
            None,
            Some(if is_en() {
                format!(
                    "System tray initialization failed ({}); main window remains available.",
                    e
                )
            } else {
                format!("系统托盘初始化失败（{}），已保留主窗口入口。", e)
            }),
        ),
    };

    if let Some(ref t) = tray {
        worker.set_tray(t.clone());
        let worker_tx = worker.tx.clone();
        let tray_for_lock = t.clone();
        t.set_session_lock_handler(move || {
            if load_key_guard_config_for_key(&key_path_for_tray)
                .map(|c| c.mode.is_master_password())
                .unwrap_or(false)
            {
                tray_for_lock.update_state(TrayStateSnapshot {
                    status_text: tr("SwitchEnv · 已锁定", "SwitchEnv · Locked").to_string(),
                    profiles: Vec::new(),
                    has_active: false,
                });
            }
            let _ = worker_tx.send(WorkerCommand::AutoLockOnSessionChange);
        });
    }

    // 7. Launch CPUI desktop application.
    let app = SwitchEnvApp::new(worker, tray, tray_rx, tray_warning);
    if let Err(e) = cpui::run(build_window_options(), app) {
        eprintln!("SwitchEnv failed to start: {}", e);
    }
}
