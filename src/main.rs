#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::mpsc;
use std::sync::Arc;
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
    // 1. Open Post-Quantum (NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM)
    //    protected SQLite database at %LOCALAPPDATA%\SwitchEnv\switchenv.db.
    //    The ML-KEM-1024 master keypair is protected at rest by current-user Windows DPAPI.
    let db_path = Storage::default_db_path().expect("无法定位本地数据目录");
    let key_path = PqcEnvelopeCrypto::default_key_path().expect("无法定位后量子密钥目录");
    let dpapi = Arc::new(DpapiCrypto);
    let pqc_crypto = Arc::new(
        PqcEnvelopeCrypto::load_or_create(&key_path, dpapi).expect("无法初始化后量子加密主密钥"),
    );
    let storage = Arc::new(Storage::open_path(&db_path, pqc_crypto).expect("无法打开本地数据库"));

    // 2. If user enabled "以管理员身份启动", elevate via UAC before taking the single-instance lock.
    if let Ok(settings) = storage.load_settings() {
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

    // 3. Create Windows platform environment & Path inspector and spawn serial worker.
    let env_store = Arc::new(WindowsEnvStore::production());
    let path_inspector = Arc::new(WindowsPathInspector);
    let worker = WorkerHandle::spawn(storage, env_store, path_inspector);

    // 4. Start system tray (degrade gracefully if tray init fails per PRD).
    let (tray_tx, tray_rx) = mpsc::channel::<TrayEvent>();
    let (tray, tray_warning) = match WindowsTray::start(tray_tx) {
        Ok(t) => (Some(Arc::new(t)), None),
        Err(e) => (
            None,
            Some(format!("系统托盘初始化失败（{}），已保留主窗口入口。", e)),
        ),
    };

    // 5. Launch CPUI desktop application.
    let app = SwitchEnvApp::new(worker, tray, tray_rx, tray_warning);
    if let Err(e) = cpui::run(build_window_options(), app) {
        eprintln!("SwitchEnv 启动失败：{}", e);
    }
}
