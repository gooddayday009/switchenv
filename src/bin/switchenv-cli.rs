use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use zeroize::Zeroizing;

use switchenv::cli::{exit_code, help_text, run_cli_entry_with_deps, CliKeyEnv, VERSION};
use switchenv::i18n::{detect_system_language, is_en, set_language};
#[cfg(windows)]
use switchenv::platform::usb::{
    clear_volatile_session_keys, find_usb_key_secret, load_volatile_session_key,
    save_volatile_session_key, DEFAULT_VOLATILE_SESSION_SLOT,
};
use switchenv::platform::windows::{DpapiCrypto, WindowsEnvStore, WindowsPathInspector};
use switchenv::storage::key_guard::load_key_guard_config_for_key;
use switchenv::storage::pqc::PqcEnvelopeCrypto;
use switchenv::storage::Storage;

#[cfg(windows)]
fn configure_utf8_console() {
    use windows::Win32::System::Console::SetConsoleOutputCP;
    const CP_UTF8: u32 = 65001;
    unsafe {
        let _ = SetConsoleOutputCP(CP_UTF8);
    }
}

#[cfg(windows)]
mod console_password {
    use std::io::{BufRead, Write};
    use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
    use windows::Win32::Foundation::{BOOL, HANDLE};
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleCtrlHandler, SetConsoleMode, CONSOLE_MODE,
        ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, STD_INPUT_HANDLE,
    };
    use zeroize::Zeroizing;

    static SAVED_STDIN_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static SAVED_STDIN_MODE: AtomicU32 = AtomicU32::new(0);

    unsafe extern "system" fn restore_echo_ctrl_handler(_ctrl_type: u32) -> BOOL {
        let raw_handle = SAVED_STDIN_HANDLE.swap(0, Ordering::SeqCst);
        if raw_handle != 0 {
            let orig_mode = CONSOLE_MODE(SAVED_STDIN_MODE.load(Ordering::SeqCst));
            let _ = SetConsoleMode(HANDLE(raw_handle as *mut core::ffi::c_void), orig_mode);
            let _ = std::io::stderr().write_all(b"\n");
        }
        BOOL(0)
    }

    struct ConsoleEchoGuard {
        orig_mode: CONSOLE_MODE,
    }

    impl Drop for ConsoleEchoGuard {
        fn drop(&mut self) {
            unsafe {
                let raw_handle = SAVED_STDIN_HANDLE.swap(0, Ordering::SeqCst);
                if raw_handle != 0 {
                    let _ = SetConsoleMode(
                        HANDLE(raw_handle as *mut core::ffi::c_void),
                        self.orig_mode,
                    );
                }
                let _ = SetConsoleCtrlHandler(Some(restore_echo_ctrl_handler), false);
            }
            let _ = writeln!(std::io::stderr());
            let _ = std::io::stderr().flush();
        }
    }

    pub fn prompt_and_read_password(prompt: &str) -> Result<Zeroizing<String>, String> {
        let mut stderr = std::io::stderr();
        stderr
            .write_all(prompt.as_bytes())
            .and_then(|_| stderr.flush())
            .map_err(|e| e.to_string())?;

        let mut orig_mode = CONSOLE_MODE::default();
        let console_guard = unsafe {
            match GetStdHandle(STD_INPUT_HANDLE) {
                Ok(handle)
                    if !handle.is_invalid()
                        && !handle.0.is_null()
                        && GetConsoleMode(handle, &mut orig_mode).is_ok() =>
                {
                    SAVED_STDIN_MODE.store(orig_mode.0, Ordering::SeqCst);
                    SAVED_STDIN_HANDLE.store(handle.0 as isize, Ordering::SeqCst);
                    let _ = SetConsoleCtrlHandler(Some(restore_echo_ctrl_handler), true);
                    let no_echo_mode = (orig_mode & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT;
                    if let Err(e) = SetConsoleMode(handle, no_echo_mode) {
                        SAVED_STDIN_HANDLE.store(0, Ordering::SeqCst);
                        let _ = SetConsoleCtrlHandler(Some(restore_echo_ctrl_handler), false);
                        return Err(e.to_string());
                    }
                    Some(ConsoleEchoGuard { orig_mode })
                }
                _ => None,
            }
        };

        let mut line = Zeroizing::new(String::new());
        let read_res = std::io::stdin().lock().read_line(&mut line);
        drop(console_guard);
        read_res.map_err(|e| e.to_string())?;

        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }
}

struct WindowsCliKeyEnv;

impl CliKeyEnv for WindowsCliKeyEnv {
    fn load_session_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        #[cfg(windows)]
        {
            load_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT)
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn save_session_key(&self, session_key: &[u8; 32]) -> Result<(), String> {
        #[cfg(windows)]
        {
            save_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT, session_key)
        }
        #[cfg(not(windows))]
        {
            let _ = session_key;
            Err("Volatile logon session cache is only supported on Windows".to_string())
        }
    }

    fn clear_session_keys(&self) {
        #[cfg(windows)]
        {
            clear_volatile_session_keys();
        }
    }

    fn find_usb_secret(&self, key_id: &str) -> Option<Zeroizing<[u8; 32]>> {
        #[cfg(windows)]
        {
            find_usb_key_secret(key_id).map(|found| found.secret)
        }
        #[cfg(not(windows))]
        {
            let _ = key_id;
            None
        }
    }

    fn prompt_master_password(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
        #[cfg(windows)]
        {
            console_password::prompt_and_read_password(prompt)
        }
        #[cfg(not(windows))]
        {
            use std::io::BufRead;
            let mut stderr = std::io::stderr();
            stderr
                .write_all(prompt.as_bytes())
                .and_then(|_| stderr.flush())
                .map_err(|e| e.to_string())?;
            let mut line = Zeroizing::new(String::new());
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            while line.ends_with('\n') || line.ends_with('\r') {
                line.pop();
            }
            Ok(line)
        }
    }
}

fn apply_bootstrap_language_hint() {
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        let key_path = PathBuf::from(base).join("SwitchEnv").join("pqc_master.key");
        if let Ok(cfg) = load_key_guard_config_for_key(&key_path) {
            if let Some(lang) = cfg.ui_prefs.language {
                set_language(lang);
            }
        }
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    configure_utf8_console();

    set_language(detect_system_language());
    apply_bootstrap_language_hint();

    let args: Vec<String> = std::env::args().skip(1).collect();

    // Fast path for help/version without touching DPAPI or SQLite.
    if args.is_empty()
        || args.iter().any(|a| a == "-h" || a == "--help")
        || (args.len() == 1 && args[0] == "help")
    {
        print!("{}", help_text());
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "-V" || a == "--version")
        || (args.len() == 1 && args[0] == "version")
    {
        println!("switchenv-cli {}", VERSION);
        return ExitCode::SUCCESS;
    }

    let db_path = match Storage::default_db_path() {
        Ok(p) => p,
        Err(e) => {
            if is_en() {
                eprintln!("Error: failed to locate local data directory ({})", e);
            } else {
                eprintln!("错误：无法定位本地数据目录（{}）", e);
            }
            return ExitCode::from(exit_code::ERROR as u8);
        }
    };
    let key_path = match PqcEnvelopeCrypto::default_key_path() {
        Ok(p) => p,
        Err(e) => {
            if is_en() {
                eprintln!("Error: failed to locate PQC key directory ({})", e);
            } else {
                eprintln!("错误：无法定位后量子密钥目录（{}）", e);
            }
            return ExitCode::from(exit_code::ERROR as u8);
        }
    };

    let dpapi = Arc::new(DpapiCrypto);
    let key_env = WindowsCliKeyEnv;
    let env_store = WindowsEnvStore::production();
    let path_inspector = WindowsPathInspector;

    let output = run_cli_entry_with_deps(
        &args,
        &db_path,
        &key_path,
        dpapi,
        &key_env,
        &env_store,
        &path_inspector,
    );
    if !output.stdout.is_empty() {
        let _ = std::io::stdout().write_all(output.stdout.as_bytes());
    }
    if !output.stderr.is_empty() {
        let _ = std::io::stderr().write_all(output.stderr.as_bytes());
    }

    ExitCode::from((output.exit_code & 0xff) as u8)
}
