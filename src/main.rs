#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::mpsc;
use std::sync::Arc;
use switchenv::i18n::{detect_system_language, is_en, set_language};
use switchenv::platform::windows::{
    acquire_single_instance, is_process_elevated, relaunch_as_admin, DpapiCrypto, WindowsEnvStore,
    WindowsPathInspector, WindowsTray,
};
use switchenv::platform::TrayEvent;
use switchenv::storage::pqc::PqcEnvelopeCrypto;
use switchenv::storage::Storage;
use switchenv::ui::{build_window_options, SwitchEnvApp};
use switchenv::worker::WorkerHandle;

fn main() {
    // 0. Detect initial language from system region/locale before any startup messages.
    let system_lang = detect_system_language();
    set_language(system_lang);

    // 1. Open Post-Quantum (NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM)
    //    protected SQLite database at %LOCALAPPDATA%\SwitchEnv\switchenv.db.
    //    The ML-KEM-1024 master keypair is protected at rest by current-user Windows DPAPI.
    let db_path = Storage::default_db_path().expect("Failed to locate local app data directory");
    let key_path =
        PqcEnvelopeCrypto::default_key_path().expect("Failed to locate PQC master key directory");
    let dpapi = Arc::new(DpapiCrypto);
    let pqc_crypto = Arc::new(
        PqcEnvelopeCrypto::load_or_create(&key_path, dpapi)
            .expect("Failed to initialize PQC master key"),
    );
    let storage = Arc::new(Storage::open_path(&db_path, pqc_crypto).expect("Failed to open local DB"));

    // 2. Load saved settings: initialize language from system region on first launch,
    //    and elevate via UAC if "run as administrator" is enabled.
    if let Ok(mut settings) = storage.load_settings() {
        let lang = match settings.language {
            Some(saved) => saved,
            None => {
                settings.language = Some(system_lang);
                let _ = storage.save_settings(&settings);
                system_lang
            }
        };
        set_language(lang);

        let skip_elevate = std::env::args().any(|a| a == "--no-elevate");
        if settings.run_as_admin && !is_process_elevated() && !skip_elevate {
            if relaunch_as_admin().is_ok() {
                return;
            }
        }
    }

    // 3. Per-user single-instance guard; second instance activates existing window and exits.
    let _instance_guard = match acquire_single_instance() {
        Ok(Some(guard)) => guard,
        Ok(None) => return,
        Err(e) => {
            eprintln!("Single-instance check warning: {}", e);
            return;
        }
    };

    // 4. Create Windows platform environment & Path inspector and spawn serial worker.
    let env_store = Arc::new(WindowsEnvStore::production());
    let path_inspector = Arc::new(WindowsPathInspector);
    let worker = WorkerHandle::spawn(storage, env_store, path_inspector);

    // 5. Start system tray (degrade gracefully if tray init fails per PRD).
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

    // 6. Launch CPUI desktop application.
    let app = SwitchEnvApp::new(worker, tray, tray_rx, tray_warning);
    if let Err(e) = cpui::run(build_window_options(), app) {
        eprintln!("SwitchEnv failed to start: {}", e);
    }
}
