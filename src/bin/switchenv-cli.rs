use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use switchenv::cli::{exit_code, help_text, run_cli_with_deps, VERSION};
use switchenv::i18n::{detect_system_language, is_en, set_language};
use switchenv::platform::windows::{DpapiCrypto, WindowsEnvStore, WindowsPathInspector};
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

fn main() -> ExitCode {
    #[cfg(windows)]
    configure_utf8_console();

    set_language(detect_system_language());

    let args: Vec<String> = std::env::args().skip(1).collect();

    // Fast path for help/version without touching DPAPI or SQLite.
    if args.is_empty()
        || args
            .iter()
            .any(|a| a == "-h" || a == "--help" || a == "help")
    {
        print!("{}", help_text());
        return ExitCode::SUCCESS;
    }
    if args
        .iter()
        .any(|a| a == "-V" || a == "--version" || a == "version")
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
    let pqc_crypto = match PqcEnvelopeCrypto::load_or_create(&key_path, dpapi) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            if is_en() {
                eprintln!("Error: failed to initialize PQC master key ({})", e);
            } else {
                eprintln!("错误：无法初始化后量子加密主密钥（{}）", e);
            }
            return ExitCode::from(exit_code::ERROR as u8);
        }
    };
    let storage = match Storage::open_path(&db_path, pqc_crypto) {
        Ok(s) => s,
        Err(e) => {
            if is_en() {
                eprintln!("Error: failed to open local database ({})", e);
            } else {
                eprintln!("错误：无法打开本地数据库（{}）", e);
            }
            return ExitCode::from(exit_code::ERROR as u8);
        }
    };

    let env_store = WindowsEnvStore::production();
    let path_inspector = WindowsPathInspector;

    let output = run_cli_with_deps(&args, &storage, &env_store, &path_inspector);
    if !output.stdout.is_empty() {
        let _ = std::io::stdout().write_all(output.stdout.as_bytes());
    }
    if !output.stderr.is_empty() {
        let _ = std::io::stderr().write_all(output.stderr.as_bytes());
    }

    ExitCode::from((output.exit_code & 0xff) as u8)
}
