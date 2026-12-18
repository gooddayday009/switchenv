use crate::core::engine::{
    detect_conflicts, execute_plan, plan_apply_profile, plan_deactivate,
    resolve_conflicts_deactivate_keep_external, BroadcastResult, EnvStore, PlanResult, StateStore,
};
use crate::core::model::{AppliedState, ConflictItem, DiffItem, HistoryActionKind, Profile};
use crate::core::parser::parse_profile_text_with_path;
use crate::core::path::PathInspector;
use crate::i18n::{is_en, set_language, tr};
use crate::storage::key_guard::{
    format_usb_key_id, load_key_guard_config_for_key, unlock_or_create_dpapi,
    unlock_with_master_password, unlock_with_session_key, unlock_with_usb_secret,
    KeyProtectionMode,
};
use crate::storage::{CryptoProvider, Storage};
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit codes returned by the CLI.
pub mod exit_code {
    pub const OK: i32 = 0;
    pub const ERROR: i32 = 1;
    pub const CONFLICT_OR_BLOCKED: i32 = 2;
    pub const USAGE: i32 = 64;
}

/// Captured CLI execution result (stdout/stderr/exit_code) for clean testing and binary entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl CliOutput {
    fn ok(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
            exit_code: exit_code::OK,
        }
    }

    fn err(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code: code,
        }
    }

    fn with_json<T: Serialize>(code: i32, value: &T) -> Self {
        match serde_json::to_string_pretty(value) {
            Ok(s) => Self {
                stdout: format!("{}\n", s),
                stderr: String::new(),
                exit_code: code,
            },
            Err(e) => Self::err(
                exit_code::ERROR,
                if is_en() {
                    format!("JSON serialization failed: {}\n", e)
                } else {
                    format!("JSON 序列化失败：{}\n", e)
                },
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Unlock {
        json: bool,
    },
    Lock {
        json: bool,
    },
    List {
        json: bool,
    },
    Status {
        json: bool,
    },
    Switch {
        target: String,
        dry_run: bool,
        json: bool,
    },
    Deactivate {
        dry_run: bool,
        keep_external: bool,
        json: bool,
    },
}

/// Platform hooks for volatile logon-session caching, USB hidden volume lookup,
/// and interactive hidden-echo master password input.
pub trait CliKeyEnv {
    fn load_session_key(&self) -> Option<Zeroizing<[u8; 32]>>;
    fn save_session_key(&self, session_key: &[u8; 32]) -> Result<(), String>;
    fn clear_session_keys(&self);
    fn find_usb_secret(&self, key_id: &str) -> Option<Zeroizing<[u8; 32]>>;
    fn prompt_master_password(&self, prompt: &str) -> Result<Zeroizing<String>, String>;
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Help);
    }

    let mut json = false;
    let mut dry_run = false;
    let mut keep_external = false;
    let mut positional: Vec<String> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--json" => json = true,
            "--dry-run" | "-n" => dry_run = true,
            "--keep-external" => keep_external = true,
            s if s.starts_with('-') => {
                return Err(if is_en() {
                    format!("Unknown option: {}\nRun with --help for usage.", s)
                } else {
                    format!("未知参数：{}\n使用 --help 查看帮助。", s)
                });
            }
            _ => positional.push(arg.clone()),
        }
    }

    if positional.is_empty() {
        return Ok(Command::Help);
    }

    let sub = positional[0].as_str();
    let rest = &positional[1..];

    match sub {
        "help" => Ok(Command::Help),
        "version" => Ok(Command::Version),
        "unlock" => {
            if !rest.is_empty() {
                return Err(if is_en() {
                    format!("unlock does not accept extra arguments: {}", rest.join(" "))
                } else {
                    format!("unlock 不接受额外参数：{}", rest.join(" "))
                });
            }
            if dry_run || keep_external {
                return Err(tr(
                    "unlock 不支持 --dry-run 或 --keep-external 参数",
                    "unlock does not support --dry-run or --keep-external",
                )
                .to_string());
            }
            Ok(Command::Unlock { json })
        }
        "lock" => {
            if !rest.is_empty() {
                return Err(if is_en() {
                    format!("lock does not accept extra arguments: {}", rest.join(" "))
                } else {
                    format!("lock 不接受额外参数：{}", rest.join(" "))
                });
            }
            if dry_run || keep_external {
                return Err(tr(
                    "lock 不支持 --dry-run 或 --keep-external 参数",
                    "lock does not support --dry-run or --keep-external",
                )
                .to_string());
            }
            Ok(Command::Lock { json })
        }
        "list" | "ls" => {
            if !rest.is_empty() {
                return Err(if is_en() {
                    format!("list does not accept extra arguments: {}", rest.join(" "))
                } else {
                    format!("list 不接受额外参数：{}", rest.join(" "))
                });
            }
            if dry_run || keep_external {
                return Err(tr(
                    "list 不支持 --dry-run 或 --keep-external 参数",
                    "list does not support --dry-run or --keep-external",
                )
                .to_string());
            }
            Ok(Command::List { json })
        }
        "status" | "current" => {
            if !rest.is_empty() {
                return Err(if is_en() {
                    format!("status does not accept extra arguments: {}", rest.join(" "))
                } else {
                    format!("status 不接受额外参数：{}", rest.join(" "))
                });
            }
            if dry_run || keep_external {
                return Err(tr(
                    "status 不支持 --dry-run 或 --keep-external 参数",
                    "status does not support --dry-run or --keep-external",
                )
                .to_string());
            }
            Ok(Command::Status { json })
        }
        "switch" | "use" | "apply" => {
            if rest.len() != 1 {
                return Err(if is_en() {
                    format!(
                        "{} requires a profile name or ID, e.g.: switchenv-cli {} \"Development\"",
                        sub, sub
                    )
                } else {
                    format!(
                        "{} 需要指定一个方案名称或 ID，例如：switchenv-cli {} \"开发环境\"",
                        sub, sub
                    )
                });
            }
            if keep_external {
                return Err(if is_en() {
                    format!("{} does not support --keep-external", sub)
                } else {
                    format!("{} 不支持 --keep-external 参数", sub)
                });
            }
            Ok(Command::Switch {
                target: rest[0].clone(),
                dry_run,
                json,
            })
        }
        "deactivate" | "off" | "reset" => {
            if !rest.is_empty() {
                return Err(if is_en() {
                    format!("{} does not accept positional arguments: {}", sub, rest.join(" "))
                } else {
                    format!("{} 不接受位置参数：{}", sub, rest.join(" "))
                });
            }
            Ok(Command::Deactivate {
                dry_run,
                keep_external,
                json,
            })
        }
        other => Err(if is_en() {
            format!(
                "Unknown command: {}\nRun with --help to see supported commands.",
                other
            )
        } else {
            format!("未知命令：{}\n使用 --help 查看支持的命令。", other)
        }),
    }
}

pub fn help_text() -> String {
    if is_en() {
        format!(
            "SwitchEnv CLI v{VERSION} - Windows Environment Profile Switcher\n\
\n\
Usage:\n\
  switchenv-cli <command> [args] [options]\n\
\n\
Commands:\n\
  list, ls                               List all profiles and active status\n\
  status, current                        Show active profile, managed keys, and conflict keys\n\
  switch, use, apply <name|id>           Switch to the specified profile\n\
  deactivate, off, reset                 Deactivate current profile and restore baseline\n\
  unlock                                 Unlock master password session or verify USB hardware key\n\
  lock                                   Clear cached master password session key and lock session\n\
  help                                   Show this help message\n\
\n\
Options:\n\
  -n, --dry-run                          Preview key-level changes without writing\n\
  --keep-external                        Keep externally modified variables on deactivate\n\
  --json                                 Output result as JSON\n\
  -h, --help                             Show help information\n\
  -V, --version                          Show version\n\
\n\
Security:\n\
  CLI output only displays variable key names and never prints variable values.\n\
\n\
Examples:\n\
  switchenv-cli unlock\n\
  switchenv-cli list\n\
  switchenv-cli status --json\n\
  switchenv-cli use \"Development\" --dry-run\n\
  switchenv-cli use \"Development\"\n\
  switchenv-cli off\n\
  switchenv-cli lock\n"
        )
    } else {
        format!(
            "SwitchEnv CLI v{VERSION} - Windows 环境变量方案命令行工具\n\
\n\
用法:\n\
  switchenv-cli <命令> [参数] [选项]\n\
\n\
命令:\n\
  list, ls                               列出所有环境变量方案及当前启用状态\n\
  status, current                        查看当前启用方案、受管变量名与冲突变量名\n\
  switch, use, apply <方案名|ID>         切换到指定方案\n\
  deactivate, off, reset                 停用当前方案并恢复接管前的用户环境变量\n\
  unlock                                 验证主密码解锁当前登录会话，或检查 U 盘硬件钥匙状态\n\
  lock                                   清除当前登录会话的主密码解锁缓存并立即锁定\n\
  help                                   显示此帮助信息\n\
\n\
选项:\n\
  -n, --dry-run                          仅预览变量名级别的变更差异，不写入注册表或数据库\n\
  --keep-external                        停用时保留已被外部修改的变量，其余恢复原基线\n\
  --json                                 以 JSON 格式输出结果\n\
  -h, --help                             显示帮助信息\n\
  -V, --version                          显示版本号\n\
\n\
安全说明:\n\
  命令行工具最多仅展示变量名（Key），不会输出任何变量值。\n\
\n\
示例:\n\
  switchenv-cli unlock\n\
  switchenv-cli list\n\
  switchenv-cli status --json\n\
  switchenv-cli use \"开发环境\" --dry-run\n\
  switchenv-cli use \"开发环境\"\n\
  switchenv-cli off\n\
  switchenv-cli lock\n"
        )
    }
}

impl Command {
    fn wants_json(&self) -> bool {
        match self {
            Command::Unlock { json }
            | Command::Lock { json }
            | Command::List { json }
            | Command::Status { json }
            | Command::Switch { json, .. }
            | Command::Deactivate { json, .. } => *json,
            Command::Help | Command::Version => false,
        }
    }
}

/// Full binary entry workflow supporting `key_guard.json` bootstrap language/mode detection,
/// `unlock` / `lock` subcommands, and locked-state handling for DPAPI, Master Password, and USB Hidden Volume modes.
pub fn run_cli_entry_with_deps(
    args: &[String],
    db_path: &Path,
    key_path: &Path,
    dpapi: Arc<dyn CryptoProvider>,
    key_env: &dyn CliKeyEnv,
    env: &dyn EnvStore,
    inspector: &dyn PathInspector,
) -> CliOutput {
    let cfg_res = load_key_guard_config_for_key(key_path);
    if let Ok(ref cfg) = cfg_res {
        if let Some(lang) = cfg.ui_prefs.language {
            set_language(lang);
        }
    }

    let cmd = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            return CliOutput::err(
                exit_code::USAGE,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            )
        }
    };

    match &cmd {
        Command::Help => return CliOutput::ok(help_text()),
        Command::Version => return CliOutput::ok(format!("switchenv-cli {}\n", VERSION)),
        _ => {}
    }

    let cfg = match cfg_res {
        Ok(c) => c,
        Err(e) => {
            let msg = if is_en() {
                format!("Failed to load key protection config: {}", e)
            } else {
                format!("读取密钥保护配置失败：{}", e)
            };
            if cmd.wants_json() {
                return CliOutput::with_json(
                    exit_code::ERROR,
                    &CliErrorDto {
                        ok: false,
                        error: "key_config_error",
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            );
        }
    };

    match cmd {
        Command::Help | Command::Version => unreachable!(),
        Command::Unlock { json } => return cmd_unlock(key_path, &cfg.mode, dpapi, key_env, json),
        Command::Lock { json } => return cmd_lock(&cfg.mode, key_env, json),
        _ => {}
    }

    let pqc = match &cfg.mode {
        KeyProtectionMode::Dpapi => match unlock_or_create_dpapi(key_path, dpapi) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                let msg = if is_en() {
                    format!("Failed to initialize PQC master key ({})", e)
                } else {
                    format!("无法初始化后量子加密主密钥（{}）", e)
                };
                if cmd.wants_json() {
                    return CliOutput::with_json(
                        exit_code::ERROR,
                        &CliErrorDto {
                            ok: false,
                            error: "key_init_failed",
                            message: msg,
                        },
                    );
                }
                return CliOutput::err(
                    exit_code::ERROR,
                    if is_en() {
                        format!("Error: {}\n", msg)
                    } else {
                        format!("错误：{}\n", msg)
                    },
                );
            }
        },
        KeyProtectionMode::MasterPassword { hint } => {
            let unlocked = key_env
                .load_session_key()
                .and_then(|sk| unlock_with_session_key(key_path, &*sk, dpapi).ok());
            match unlocked {
                Some(c) => Arc::new(c),
                None => return format_master_password_locked_output(hint.as_deref(), cmd.wants_json()),
            }
        }
        KeyProtectionMode::UsbHiddenVolume {
            key_id,
            device_label,
        } => {
            let unlocked = key_env
                .find_usb_secret(key_id)
                .and_then(|secret| unlock_with_usb_secret(key_path, &*secret, dpapi).ok());
            match unlocked {
                Some(c) => Arc::new(c),
                None => {
                    return format_usb_locked_output(
                        key_id,
                        device_label.as_deref(),
                        cmd.wants_json(),
                    )
                }
            }
        }
    };

    let storage = match Storage::open_path(db_path, pqc) {
        Ok(s) => s,
        Err(e) => {
            let msg = if is_en() {
                format!("Failed to open local database ({})", e)
            } else {
                format!("无法打开本地数据库（{}）", e)
            };
            if cmd.wants_json() {
                return CliOutput::with_json(
                    exit_code::ERROR,
                    &CliErrorDto {
                        ok: false,
                        error: "db_open_failed",
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            );
        }
    };

    run_cli_with_deps(args, &storage, env, inspector)
}

/// Entry point with injectable dependencies (used by both the real binary and unit/integration tests).
pub fn run_cli_with_deps(
    args: &[String],
    storage: &Storage,
    env: &dyn EnvStore,
    inspector: &dyn PathInspector,
) -> CliOutput {
    // Load persisted language preference if configured.
    let loaded_settings = storage.load_settings();
    if let Ok(ref settings) = loaded_settings {
        if let Some(lang) = settings.language {
            set_language(lang);
        }
    }

    let cmd = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            return CliOutput::err(
                exit_code::USAGE,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            )
        }
    };

    match &cmd {
        Command::Help => return CliOutput::ok(help_text()),
        Command::Version => return CliOutput::ok(format!("switchenv-cli {}\n", VERSION)),
        _ => {}
    }

    match loaded_settings {
        Ok(settings) if !settings.cli_enabled => {
            let msg = tr(
                "CLI 命令行功能未启用，请在 SwitchEnv 桌面端的「设置」中开启「启用命令行工具（switchenv-cli）」。",
                "CLI is disabled. Enable \"Command-Line Tool (switchenv-cli)\" in SwitchEnv desktop Settings.",
            )
            .to_string();
            if cmd.wants_json() {
                return CliOutput::with_json(
                    exit_code::CONFLICT_OR_BLOCKED,
                    &CliDisabledDto {
                        ok: false,
                        cli_enabled: false,
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::CONFLICT_OR_BLOCKED,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            );
        }
        Ok(_) => {}
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load settings: {}\n", e)
                } else {
                    format!("读取应用设置失败：{}\n", e)
                },
            );
        }
    }

    match cmd {
        Command::Help | Command::Version => unreachable!(),
        Command::Unlock { json } => {
            let msg = tr(
                "当前会话已处于解锁状态。",
                "Current session is already unlocked.",
            )
            .to_string();
            if json {
                CliOutput::with_json(
                    exit_code::OK,
                    &UnlockResponseDto {
                        ok: true,
                        action: "unlock",
                        mode: "dpapi",
                        unlocked: true,
                        already_unlocked: true,
                        key_id: None,
                        error: None,
                        message: msg,
                    },
                )
            } else {
                CliOutput::ok(format!("{}\n", msg))
            }
        }
        Command::Lock { json } => {
            #[cfg(windows)]
            crate::platform::usb::clear_volatile_session_keys();
            let msg = tr(
                "已清除当前登录会话的主密码解锁缓存，当前会话已锁定。",
                "Cleared cached master password session key; current logon session is now locked.",
            )
            .to_string();
            if json {
                CliOutput::with_json(
                    exit_code::OK,
                    &LockResponseDto {
                        ok: true,
                        action: "lock",
                        mode: "dpapi",
                        locked: true,
                        key_id: None,
                        message: msg,
                    },
                )
            } else {
                CliOutput::ok(format!("{}\n", msg))
            }
        }
        Command::List { json } => {
            let audited =
                crate::platform::audit::AuditedEnvStore::for_cli(env, storage, "switchenv-cli list");
            cmd_list(storage, &audited, json)
        }
        Command::Status { json } => {
            let audited = crate::platform::audit::AuditedEnvStore::for_cli(
                env,
                storage,
                "switchenv-cli status",
            );
            cmd_status(storage, &audited, json)
        }
        Command::Switch {
            target,
            dry_run,
            json,
        } => {
            let ctx = if dry_run {
                "switchenv-cli use --dry-run"
            } else {
                "switchenv-cli use"
            };
            let audited = crate::platform::audit::AuditedEnvStore::for_cli(env, storage, ctx);
            cmd_switch(storage, &audited, inspector, &target, dry_run, json)
        }
        Command::Deactivate {
            dry_run,
            keep_external,
            json,
        } => {
            let ctx = match (dry_run, keep_external) {
                (true, true) => "switchenv-cli off --dry-run --keep-external",
                (true, false) => "switchenv-cli off --dry-run",
                (false, true) => "switchenv-cli off --keep-external",
                (false, false) => "switchenv-cli off",
            };
            let audited = crate::platform::audit::AuditedEnvStore::for_cli(env, storage, ctx);
            cmd_deactivate(storage, &audited, dry_run, keep_external, json)
        }
    }
}

#[derive(Serialize)]
struct CliDisabledDto {
    ok: bool,
    cli_enabled: bool,
    message: String,
}

#[derive(Serialize)]
struct CliErrorDto {
    ok: bool,
    error: &'static str,
    message: String,
}

#[derive(Serialize)]
pub struct CliLockedDto {
    pub ok: bool,
    pub error: &'static str,
    pub mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub message: String,
}

#[derive(Serialize)]
struct UnlockResponseDto {
    ok: bool,
    action: &'static str,
    mode: &'static str,
    unlocked: bool,
    already_unlocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    message: String,
}

#[derive(Serialize)]
struct LockResponseDto {
    ok: bool,
    action: &'static str,
    mode: &'static str,
    locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    message: String,
}

/// Format the locked error response (text on stderr or structured JSON on stdout)
/// when a regular CLI command runs under `MasterPassword` mode without an active session key.
pub fn format_master_password_locked_output(hint: Option<&str>, json: bool) -> CliOutput {
    let clean_hint = hint.map(str::trim).filter(|h| !h.is_empty());
    let msg = match (is_en(), clean_hint) {
        (true, Some(h)) => format!(
            "Master key is protected by a master password and the current logon session is locked (Hint: {}). Verify the master password in SwitchEnv desktop app first or run `switchenv-cli unlock`.",
            h
        ),
        (true, None) => "Master key is protected by a master password and the current logon session is locked. Verify the master password in SwitchEnv desktop app first or run `switchenv-cli unlock`.".to_string(),
        (false, Some(h)) => format!(
            "主密钥已启用主密码保护，当前登录会话处于未解锁状态（密码提示：{}）。请先在 SwitchEnv 桌面端验证主密码或运行 `switchenv-cli unlock`。",
            h
        ),
        (false, None) => "主密钥已启用主密码保护，当前登录会话处于未解锁状态。请先在 SwitchEnv 桌面端验证主密码或运行 `switchenv-cli unlock`。".to_string(),
    };

    if json {
        return CliOutput::with_json(
            exit_code::CONFLICT_OR_BLOCKED,
            &CliLockedDto {
                ok: false,
                error: "locked",
                mode: "master_password",
                hint: clean_hint.map(ToString::to_string),
                key_id: None,
                device_label: None,
                message: msg,
            },
        );
    }

    CliOutput::err(
        exit_code::CONFLICT_OR_BLOCKED,
        if is_en() {
            format!("Error: {}\n", msg)
        } else {
            format!("错误：{}\n", msg)
        },
    )
}

/// Format the locked error response (text on stderr or structured JSON on stdout)
/// when a regular CLI command runs under `UsbHiddenVolume` mode without the bound USB hardware key.
pub fn format_usb_locked_output(
    key_id: &str,
    device_label: Option<&str>,
    json: bool,
) -> CliOutput {
    let formatted_id = format_usb_key_id(key_id);
    let clean_label = device_label.map(str::trim).filter(|l| !l.is_empty());
    let msg = match (is_en(), clean_label) {
        (true, Some(lbl)) => format!(
            "Master key is protected by a USB hidden volume hardware key, and no matching USB key was detected (Key ID: {}, Device: {}). Insert the corresponding USB key and try again.",
            formatted_id, lbl
        ),
        (true, None) => format!(
            "Master key is protected by a USB hidden volume hardware key, and no matching USB key was detected (Key ID: {}). Insert the corresponding USB key and try again.",
            formatted_id
        ),
        (false, Some(lbl)) => format!(
            "主密钥已受 U 盘隐藏分区硬件钥匙保护，未检测到匹配的钥匙 U 盘（Key ID: {}，设备：{}）。请插入对应的钥匙 U 盘后再试。",
            formatted_id, lbl
        ),
        (false, None) => format!(
            "主密钥已受 U 盘隐藏分区硬件钥匙保护，未检测到匹配的钥匙 U 盘（Key ID: {}）。请插入对应的钥匙 U 盘后再试。",
            formatted_id
        ),
    };

    if json {
        return CliOutput::with_json(
            exit_code::CONFLICT_OR_BLOCKED,
            &CliLockedDto {
                ok: false,
                error: "locked",
                mode: "usb_hidden_volume",
                hint: None,
                key_id: Some(formatted_id),
                device_label: clean_label.map(ToString::to_string),
                message: msg,
            },
        );
    }

    CliOutput::err(
        exit_code::CONFLICT_OR_BLOCKED,
        if is_en() {
            format!("Error: {}\n", msg)
        } else {
            format!("错误：{}\n", msg)
        },
    )
}

fn build_master_password_prompt(hint: Option<&str>) -> String {
    let clean_hint = hint.map(str::trim).filter(|h| !h.is_empty());
    match (is_en(), clean_hint) {
        (true, Some(h)) => format!(
            "Password hint: {}\nEnter SwitchEnv master password: ",
            h
        ),
        (true, None) => "Enter SwitchEnv master password: ".to_string(),
        (false, Some(h)) => format!("密码提示：{}\n请输入 SwitchEnv 主密码：", h),
        (false, None) => "请输入 SwitchEnv 主密码：".to_string(),
    }
}

fn cmd_unlock(
    key_path: &Path,
    mode: &KeyProtectionMode,
    dpapi: Arc<dyn CryptoProvider>,
    key_env: &dyn CliKeyEnv,
    json: bool,
) -> CliOutput {
    match mode {
        KeyProtectionMode::Dpapi => {
            let msg = tr(
                "当前为系统默认 DPAPI 模式，由当前 Windows 登录凭据自动保护，无需手动解锁。",
                "Current mode is system default DPAPI; protected automatically by Windows credentials, no manual unlock needed.",
            )
            .to_string();
            if json {
                CliOutput::with_json(
                    exit_code::OK,
                    &UnlockResponseDto {
                        ok: true,
                        action: "unlock",
                        mode: "dpapi",
                        unlocked: true,
                        already_unlocked: true,
                        key_id: None,
                        error: None,
                        message: msg,
                    },
                )
            } else {
                CliOutput::ok(format!("{}\n", msg))
            }
        }
        KeyProtectionMode::MasterPassword { hint } => {
            if let Some(sk) = key_env.load_session_key() {
                if unlock_with_session_key(key_path, &*sk, dpapi.clone()).is_ok() {
                    let msg = tr(
                        "当前登录会话已处于解锁状态，无需重复输入主密码。",
                        "Current logon session is already unlocked; no need to re-enter the master password.",
                    )
                    .to_string();
                    if json {
                        return CliOutput::with_json(
                            exit_code::OK,
                            &UnlockResponseDto {
                                ok: true,
                                action: "unlock",
                                mode: "master_password",
                                unlocked: true,
                                already_unlocked: true,
                                key_id: None,
                                error: None,
                                message: msg,
                            },
                        );
                    }
                    return CliOutput::ok(format!("{}\n", msg));
                }
            }

            let prompt = build_master_password_prompt(hint.as_deref());
            let pwd = match key_env.prompt_master_password(&prompt) {
                Ok(p) => p,
                Err(e) => {
                    let msg = if is_en() {
                        format!("Failed to read master password: {}", e)
                    } else {
                        format!("读取主密码输入失败：{}", e)
                    };
                    if json {
                        return CliOutput::with_json(
                            exit_code::ERROR,
                            &UnlockResponseDto {
                                ok: false,
                                action: "unlock",
                                mode: "master_password",
                                unlocked: false,
                                already_unlocked: false,
                                key_id: None,
                                error: Some("input_failed"),
                                message: msg,
                            },
                        );
                    }
                    return CliOutput::err(
                        exit_code::ERROR,
                        if is_en() {
                            format!("Error: {}\n", msg)
                        } else {
                            format!("错误：{}\n", msg)
                        },
                    );
                }
            };

            match unlock_with_master_password(key_path, &pwd, dpapi) {
                Ok((_pqc, session_key)) => {
                    if let Err(e) = key_env.save_session_key(&session_key) {
                        let msg = if is_en() {
                            format!("Master password verified, but failed to cache logon session key: {}", e)
                        } else {
                            format!("主密码验证通过，但写入当前登录会话易失缓存失败：{}", e)
                        };
                        if json {
                            return CliOutput::with_json(
                                exit_code::ERROR,
                                &UnlockResponseDto {
                                    ok: false,
                                    action: "unlock",
                                    mode: "master_password",
                                    unlocked: false,
                                    already_unlocked: false,
                                    key_id: None,
                                    error: Some("session_cache_failed"),
                                    message: msg,
                                },
                            );
                        }
                        return CliOutput::err(
                            exit_code::ERROR,
                            if is_en() {
                                format!("Error: {}\n", msg)
                            } else {
                                format!("错误：{}\n", msg)
                            },
                        );
                    }

                    let msg = tr(
                        "主密码验证通过，已解锁当前 Windows 登录会话（注销或运行 `switchenv-cli lock` 前有效）。",
                        "Master password verified. Unlocked for the current Windows logon session (valid until sign-out or `switchenv-cli lock`).",
                    )
                    .to_string();
                    if json {
                        CliOutput::with_json(
                            exit_code::OK,
                            &UnlockResponseDto {
                                ok: true,
                                action: "unlock",
                                mode: "master_password",
                                unlocked: true,
                                already_unlocked: false,
                                key_id: None,
                                error: None,
                                message: msg,
                            },
                        )
                    } else {
                        CliOutput::ok(format!("{}\n", msg))
                    }
                }
                Err(e) => {
                    if json {
                        CliOutput::with_json(
                            exit_code::ERROR,
                            &UnlockResponseDto {
                                ok: false,
                                action: "unlock",
                                mode: "master_password",
                                unlocked: false,
                                already_unlocked: false,
                                key_id: None,
                                error: Some("invalid_password"),
                                message: e,
                            },
                        )
                    } else {
                        CliOutput::err(
                            exit_code::ERROR,
                            if is_en() {
                                format!("Error: {}\n", e)
                            } else {
                                format!("错误：{}\n", e)
                            },
                        )
                    }
                }
            }
        }
        KeyProtectionMode::UsbHiddenVolume {
            key_id,
            device_label,
        } => {
            let formatted_id = format_usb_key_id(key_id);
            let clean_label = device_label.as_deref().map(str::trim).filter(|l| !l.is_empty());
            if let Some(secret) = key_env.find_usb_secret(key_id) {
                if unlock_with_usb_secret(key_path, &*secret, dpapi).is_ok() {
                    let msg = match (is_en(), clean_label) {
                        (true, Some(lbl)) => format!(
                            "Detected matching USB hardware key (Key ID: {}, Device: {}); online and ready.",
                            formatted_id, lbl
                        ),
                        (true, None) => format!(
                            "Detected matching USB hardware key (Key ID: {}); online and ready.",
                            formatted_id
                        ),
                        (false, Some(lbl)) => format!(
                            "已检测到匹配的 U 盘硬件钥匙（Key ID: {}，设备：{}），钥匙在线可用。",
                            formatted_id, lbl
                        ),
                        (false, None) => format!(
                            "已检测到匹配的 U 盘硬件钥匙（Key ID: {}），钥匙在线可用。",
                            formatted_id
                        ),
                    };
                    if json {
                        return CliOutput::with_json(
                            exit_code::OK,
                            &UnlockResponseDto {
                                ok: true,
                                action: "unlock",
                                mode: "usb_hidden_volume",
                                unlocked: true,
                                already_unlocked: true,
                                key_id: Some(formatted_id),
                                error: None,
                                message: msg,
                            },
                        );
                    }
                    return CliOutput::ok(format!("{}\n", msg));
                }
            }
            format_usb_locked_output(key_id, device_label.as_deref(), json)
        }
    }
}

fn cmd_lock(mode: &KeyProtectionMode, key_env: &dyn CliKeyEnv, json: bool) -> CliOutput {
    key_env.clear_session_keys();
    match mode {
        KeyProtectionMode::MasterPassword { .. } => {
            let msg = tr(
                "已清除当前登录会话的主密码易失缓存，当前会话已锁定。",
                "Cleared volatile master password cache; current logon session is now locked.",
            )
            .to_string();
            if json {
                CliOutput::with_json(
                    exit_code::OK,
                    &LockResponseDto {
                        ok: true,
                        action: "lock",
                        mode: "master_password",
                        locked: true,
                        key_id: None,
                        message: msg,
                    },
                )
            } else {
                CliOutput::ok(format!("{}\n", msg))
            }
        }
        KeyProtectionMode::UsbHiddenVolume { key_id, .. } => {
            let formatted_id = format_usb_key_id(key_id);
            let msg = if is_en() {
                format!(
                    "Cleared session cache. Current mode is USB Hidden Volume encryption (Key ID: {}); unplug the USB hardware key directly to physically lock.",
                    formatted_id
                )
            } else {
                format!(
                    "已清除会话易失缓存。当前为 U 盘隐藏分区加密模式（Key ID: {}），请直接拔出 U 盘硬件钥匙以完成物理锁定。",
                    formatted_id
                )
            };
            if json {
                CliOutput::with_json(
                    exit_code::OK,
                    &LockResponseDto {
                        ok: true,
                        action: "lock",
                        mode: "usb_hidden_volume",
                        locked: false,
                        key_id: Some(formatted_id),
                        message: msg,
                    },
                )
            } else {
                CliOutput::ok(format!("{}\n", msg))
            }
        }
        KeyProtectionMode::Dpapi => {
            let msg = tr(
                "已清除当前登录会话的易失缓存（当前为系统默认 DPAPI 模式，如需锁定保护请在桌面端启用主密码或 U 盘硬件钥匙）。",
                "Cleared volatile logon session cache (current mode is system default DPAPI; enable Master Password or USB Hardware Key in desktop Settings for lock protection).",
            )
            .to_string();
            if json {
                CliOutput::with_json(
                    exit_code::OK,
                    &LockResponseDto {
                        ok: true,
                        action: "lock",
                        mode: "dpapi",
                        locked: false,
                        key_id: None,
                        message: msg,
                    },
                )
            } else {
                CliOutput::ok(format!("{}\n", msg))
            }
        }
    }
}

// ============================================================================
// JSON Output DTOs (Key-only: never exposes variable values)
// ============================================================================

#[derive(Serialize)]
struct ProfileSummaryDto {
    id: String,
    name: String,
    note: String,
    revision: u64,
    active: bool,
    var_count: usize,
    path_count: usize,
    updated_at: String,
}

#[derive(Serialize)]
struct ListResponseDto {
    active_profile_id: Option<String>,
    active_profile_name: Option<String>,
    has_pending_recovery: bool,
    conflict_count: usize,
    profiles: Vec<ProfileSummaryDto>,
}

#[derive(Serialize)]
struct StatusResponseDto {
    active: bool,
    profile_id: Option<String>,
    profile_name: Option<String>,
    revision: Option<u64>,
    applied_at: Option<String>,
    has_pending_recovery: bool,
    pending_recovery_operation: Option<String>,
    conflict_keys: Vec<String>,
    managed_keys: Vec<String>,
}

#[derive(Serialize)]
struct DiffKeyDto {
    key: String,
    category: &'static str,
}

#[derive(Serialize)]
struct SwitchResponseDto {
    ok: bool,
    dry_run: bool,
    action: &'static str,
    profile_id: Option<String>,
    profile_name: Option<String>,
    changed: bool,
    broadcast: Option<String>,
    diffs: Vec<DiffKeyDto>,
    conflict_keys: Vec<String>,
    blocked_reasons: Vec<String>,
    message: String,
}

// ============================================================================
// Command Implementations
// ============================================================================

fn short_id(id: &str) -> &str {
    if id.len() >= 8 {
        &id[..8]
    } else {
        id
    }
}

fn summarize_profile_counts(profile: &Profile) -> (usize, usize) {
    match parse_profile_text_with_path(&profile.raw_text) {
        Ok(parsed) => {
            let path_count = if !profile.path_entries.is_empty() {
                profile.path_entries.len()
            } else {
                parsed.path_entries.len()
            };
            (parsed.actions.len(), path_count)
        }
        Err(_) => (0, profile.path_entries.len()),
    }
}

fn diff_to_dto(d: &DiffItem) -> DiffKeyDto {
    DiffKeyDto {
        key: d.key.clone(),
        category: d.category.label(),
    }
}

fn broadcast_label(b: &BroadcastResult) -> String {
    match b {
        BroadcastResult::Sent => "sent".to_string(),
        BroadcastResult::TimedOut => "timed_out".to_string(),
        BroadcastResult::Failed(e) => format!("failed: {}", e),
    }
}

fn format_conflicts_text(conflicts: &[ConflictItem], hint: &str) -> String {
    let mut out = if is_en() {
        format!(
            "Detected {} external modification conflict(s); operation aborted:\n",
            conflicts.len()
        )
    } else {
        format!("检测到 {} 项外部修改冲突，已中止操作：\n", conflicts.len())
    };
    for c in conflicts {
        out.push_str(&format!("  - {}\n", c.key));
    }
    if !hint.is_empty() {
        if is_en() {
            out.push_str(&format!("Hint: {}\n", hint));
        } else {
            out.push_str(&format!("提示：{}\n", hint));
        }
    }
    out
}

fn format_diffs_text(diffs: &[DiffItem]) -> String {
    if diffs.is_empty() {
        return tr("  (无环境变量差异)\n", "  (no environment variable changes)\n").to_string();
    }
    let mut out = String::new();
    for d in diffs {
        out.push_str(&format!("  [{}] {}\n", d.category.label(), d.key));
    }
    out
}

fn resolve_profile<'a>(profiles: &'a [Profile], query: &str) -> Result<&'a Profile, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err(tr("方案名称或 ID 不能为空", "Profile name or ID cannot be empty").to_string());
    }

    // 1. Exact ID match
    if let Some(p) = profiles.iter().find(|p| p.id == q) {
        return Ok(p);
    }

    // 2. Exact name match (case-sensitive)
    let exact_name: Vec<&Profile> = profiles.iter().filter(|p| p.name == q).collect();
    if exact_name.len() == 1 {
        return Ok(exact_name[0]);
    }
    if exact_name.len() > 1 {
        return Err(ambiguous_profile_error(q, &exact_name));
    }

    // 3. Case-insensitive name match
    let ci_name: Vec<&Profile> = profiles
        .iter()
        .filter(|p| p.name.eq_ignore_ascii_case(q))
        .collect();
    if ci_name.len() == 1 {
        return Ok(ci_name[0]);
    }
    if ci_name.len() > 1 {
        return Err(ambiguous_profile_error(q, &ci_name));
    }

    // 4. Unique ID prefix match
    let id_prefix: Vec<&Profile> = profiles.iter().filter(|p| p.id.starts_with(q)).collect();
    if id_prefix.len() == 1 {
        return Ok(id_prefix[0]);
    }
    if id_prefix.len() > 1 {
        return Err(ambiguous_profile_error(q, &id_prefix));
    }

    Err(if is_en() {
        format!(
            "Profile \"{}\" not found. Run `switchenv-cli list` to see available profiles.",
            q
        )
    } else {
        format!(
            "未找到方案「{}」。请使用 `switchenv-cli list` 查看可用方案。",
            q
        )
    })
}

fn ambiguous_profile_error(query: &str, matches: &[&Profile]) -> String {
    let mut msg = if is_en() {
        format!(
            "Multiple profiles match \"{}\". Specify the full ID instead:\n",
            query
        )
    } else {
        format!("找到多个匹配「{}」的方案，请改用完整 ID 指定：\n", query)
    };
    for p in matches {
        msg.push_str(&format!("  - {} ({})\n", p.name, p.id));
    }
    msg.trim_end().to_string()
}

fn cmd_list(storage: &Storage, env: &dyn EnvStore, json: bool) -> CliOutput {
    let profiles = match storage.list_profiles() {
        Ok(p) => p,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to list profiles: {}\n", e)
                } else {
                    format!("读取方案列表失败：{}\n", e)
                },
            )
        }
    };
    let applied = match storage.load_applied_state() {
        Ok(a) => a,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load applied state: {}\n", e)
                } else {
                    format!("读取当前状态失败：{}\n", e)
                },
            )
        }
    };
    let pending = match storage.load_pending_recovery() {
        Ok(p) => p,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load recovery state: {}\n", e)
                } else {
                    format!("读取恢复状态失败：{}\n", e)
                },
            )
        }
    };
    let conflicts = match &applied {
        Some(a) => detect_conflicts(a, env).unwrap_or_default(),
        None => Vec::new(),
    };

    let active_id = applied.as_ref().map(|a| a.profile_id.as_str());

    if json {
        let dto = ListResponseDto {
            active_profile_id: applied.as_ref().map(|a| a.profile_id.clone()),
            active_profile_name: applied.as_ref().map(|a| a.profile_name.clone()),
            has_pending_recovery: pending.is_some(),
            conflict_count: conflicts.len(),
            profiles: profiles
                .iter()
                .map(|p| {
                    let (var_count, path_count) = summarize_profile_counts(p);
                    ProfileSummaryDto {
                        id: p.id.clone(),
                        name: p.name.clone(),
                        note: p.note.clone(),
                        revision: p.revision,
                        active: active_id == Some(p.id.as_str()),
                        var_count,
                        path_count,
                        updated_at: p.updated_at.to_rfc3339(),
                    }
                })
                .collect(),
        };
        return CliOutput::with_json(exit_code::OK, &dto);
    }

    let mut out = String::new();
    if pending.is_some() {
        out.push_str(tr(
            "警告：存在未完成的异常中断恢复记录，建议先在桌面端完成恢复。\n\n",
            "Warning: Unfinished crash recovery record found. Complete recovery in the desktop app first.\n\n",
        ));
    }
    if profiles.is_empty() {
        out.push_str(tr("当前没有任何环境变量方案。\n", "No profiles configured.\n"));
        return CliOutput::ok(out);
    }

    if is_en() {
        out.push_str(&format!("{} profile(s):\n", profiles.len()));
    } else {
        out.push_str(&format!("共 {} 个方案：\n", profiles.len()));
    }
    for p in &profiles {
        let is_active = active_id == Some(p.id.as_str());
        let marker = if is_active { "*" } else { " " };
        let (var_count, path_count) = summarize_profile_counts(p);
        let path_part = if path_count > 0 {
            format!(", Path +{}", path_count)
        } else {
            String::new()
        };
        let note_part = if p.note.trim().is_empty() {
            String::new()
        } else {
            format!("  - {}", p.note.trim())
        };
        if is_en() {
            out.push_str(&format!(
                " {} {}  [{}]  ({} vars{}, rev {}){}\n",
                marker,
                p.name,
                short_id(&p.id),
                var_count,
                path_part,
                p.revision,
                note_part
            ));
        } else {
            out.push_str(&format!(
                " {} {}  [{}]  ({} 变量{}, rev {}){}\n",
                marker,
                p.name,
                short_id(&p.id),
                var_count,
                path_part,
                p.revision,
                note_part
            ));
        }
    }

    if let Some(ref a) = applied {
        if conflicts.is_empty() {
            if is_en() {
                out.push_str(&format!("\nActive: {}\n", a.profile_name));
            } else {
                out.push_str(&format!("\n当前启用：{}\n", a.profile_name));
            }
        } else if is_en() {
            out.push_str(&format!(
                "\nActive: {} (Warning: {} external conflict(s) detected)\n",
                a.profile_name,
                conflicts.len()
            ));
        } else {
            out.push_str(&format!(
                "\n当前启用：{}（警告：检测到 {} 项外部修改冲突）\n",
                a.profile_name,
                conflicts.len()
            ));
        }
    } else {
        out.push_str(tr("\n当前未启用任何方案。\n", "\nNo active profile.\n"));
    }

    CliOutput::ok(out)
}

fn cmd_status(storage: &Storage, env: &dyn EnvStore, json: bool) -> CliOutput {
    let applied = match storage.load_applied_state() {
        Ok(a) => a,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load applied state: {}\n", e)
                } else {
                    format!("读取当前状态失败：{}\n", e)
                },
            )
        }
    };
    let pending = match storage.load_pending_recovery() {
        Ok(p) => p,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load recovery state: {}\n", e)
                } else {
                    format!("读取恢复状态失败：{}\n", e)
                },
            )
        }
    };
    let conflicts = match &applied {
        Some(a) => match detect_conflicts(a, env) {
            Ok(c) => c,
            Err(e) => {
                return CliOutput::err(
                    exit_code::ERROR,
                    if is_en() {
                        format!("Failed to check environment conflicts: {}\n", e)
                    } else {
                        format!("检查环境变量冲突失败：{}\n", e)
                    },
                )
            }
        },
        None => Vec::new(),
    };

    if json {
        let dto = StatusResponseDto {
            active: applied.is_some(),
            profile_id: applied.as_ref().map(|a| a.profile_id.clone()),
            profile_name: applied.as_ref().map(|a| a.profile_name.clone()),
            revision: applied.as_ref().map(|a| a.revision),
            applied_at: applied.as_ref().map(|a| a.applied_at.to_rfc3339()),
            has_pending_recovery: pending.is_some(),
            pending_recovery_operation: pending.as_ref().map(|p| p.operation.clone()),
            conflict_keys: conflicts.iter().map(|c| c.key.clone()).collect(),
            managed_keys: applied
                .as_ref()
                .map(|a| a.managed_keys.values().map(|m| m.key.clone()).collect())
                .unwrap_or_default(),
        };
        return CliOutput::with_json(exit_code::OK, &dto);
    }

    let mut out = String::new();
    if let Some(ref p) = pending {
        if is_en() {
            out.push_str(&format!(
                "Recovery: Unfinished operation ({})\n",
                p.operation
            ));
        } else {
            out.push_str(&format!("恢复状态：存在未完成的操作（{}）\n", p.operation));
        }
    }

    match applied {
        None => {
            out.push_str(tr(
                "当前状态：未启用任何方案\n",
                "Status: No active profile\n",
            ));
        }
        Some(a) => {
            if is_en() {
                out.push_str(&format!(
                    "Status: Active \"{}\" [{}] (rev {})\n",
                    a.profile_name,
                    short_id(&a.profile_id),
                    a.revision
                ));
                out.push_str(&format!("Applied at: {}\n", a.applied_at.to_rfc3339()));
                out.push_str(&format!("Managed keys ({}):\n", a.managed_keys.len()));
            } else {
                out.push_str(&format!(
                    "当前状态：已启用「{}」 [{}] (rev {})\n",
                    a.profile_name,
                    short_id(&a.profile_id),
                    a.revision
                ));
                out.push_str(&format!("启用时间：{}\n", a.applied_at.to_rfc3339()));
                out.push_str(&format!("受管变量名（{} 项）：\n", a.managed_keys.len()));
            }
            for m in a.managed_keys.values() {
                out.push_str(&format!("  - {}\n", m.key));
            }
            if !conflicts.is_empty() {
                out.push('\n');
                out.push_str(&format_conflicts_text(
                    &conflicts,
                    tr(
                        "可运行 `switchenv-cli deactivate --keep-external` 停用并保留外部改动。",
                        "Run `switchenv-cli deactivate --keep-external` to deactivate while keeping external changes.",
                    ),
                ));
            }
        }
    }

    CliOutput::ok(out)
}

fn cmd_switch(
    storage: &Storage,
    env: &dyn EnvStore,
    inspector: &dyn PathInspector,
    target: &str,
    dry_run: bool,
    json: bool,
) -> CliOutput {
    if let Ok(Some(pending)) = storage.load_pending_recovery() {
        let msg = if is_en() {
            format!(
                "Unfinished recovery record ({}). Complete recovery before switching.",
                pending.operation
            )
        } else {
            format!(
                "存在未完成的异常恢复记录（{}），请先完成恢复后再切换方案。",
                pending.operation
            )
        };
        if json {
            return CliOutput::with_json(
                exit_code::CONFLICT_OR_BLOCKED,
                &SwitchResponseDto {
                    ok: false,
                    dry_run,
                    action: "switch",
                    profile_id: None,
                    profile_name: None,
                    changed: false,
                    broadcast: None,
                    diffs: Vec::new(),
                    conflict_keys: Vec::new(),
                    blocked_reasons: vec![msg.clone()],
                    message: msg,
                },
            );
        }
        return CliOutput::err(
            exit_code::CONFLICT_OR_BLOCKED,
            if is_en() {
                format!("Error: {}\n", msg)
            } else {
                format!("错误：{}\n", msg)
            },
        );
    }

    let profiles = match storage.list_profiles() {
        Ok(p) => p,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to list profiles: {}\n", e)
                } else {
                    format!("读取方案列表失败：{}\n", e)
                },
            )
        }
    };
    let profile = match resolve_profile(&profiles, target) {
        Ok(p) => p,
        Err(msg) => {
            if json {
                return CliOutput::with_json(
                    exit_code::ERROR,
                    &SwitchResponseDto {
                        ok: false,
                        dry_run,
                        action: "switch",
                        profile_id: None,
                        profile_name: None,
                        changed: false,
                        broadcast: None,
                        diffs: Vec::new(),
                        conflict_keys: Vec::new(),
                        blocked_reasons: Vec::new(),
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            );
        }
    };

    let current = match storage.load_applied_state() {
        Ok(a) => a,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load applied state: {}\n", e)
                } else {
                    format!("读取当前状态失败：{}\n", e)
                },
            )
        }
    };

    let plan_res = match plan_apply_profile(profile, current.as_ref(), env, inspector) {
        Ok(r) => r,
        Err(e) => {
            let msg = e.to_string();
            if json {
                return CliOutput::with_json(
                    exit_code::ERROR,
                    &SwitchResponseDto {
                        ok: false,
                        dry_run,
                        action: "switch",
                        profile_id: Some(profile.id.clone()),
                        profile_name: Some(profile.name.clone()),
                        changed: false,
                        broadcast: None,
                        diffs: Vec::new(),
                        conflict_keys: Vec::new(),
                        blocked_reasons: Vec::new(),
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Error: {}\n", msg)
                } else {
                    format!("错误：{}\n", msg)
                },
            );
        }
    };

    let plan = match plan_res {
        PlanResult::Conflicts(conflicts) => {
            let msg = if is_en() {
                format!(
                    "Detected {} external modification conflict(s); switch aborted",
                    conflicts.len()
                )
            } else {
                format!("检测到 {} 项外部修改冲突，已中止切换", conflicts.len())
            };
            if json {
                return CliOutput::with_json(
                    exit_code::CONFLICT_OR_BLOCKED,
                    &SwitchResponseDto {
                        ok: false,
                        dry_run,
                        action: "switch",
                        profile_id: Some(profile.id.clone()),
                        profile_name: Some(profile.name.clone()),
                        changed: false,
                        broadcast: None,
                        diffs: Vec::new(),
                        conflict_keys: conflicts.iter().map(|c| c.key.clone()).collect(),
                        blocked_reasons: Vec::new(),
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::CONFLICT_OR_BLOCKED,
                format_conflicts_text(
                    &conflicts,
                    tr(
                        "可先运行 `switchenv-cli deactivate --keep-external` 停用并保留外部改动，或在桌面端处理冲突。",
                        "Run `switchenv-cli deactivate --keep-external` first, or resolve conflicts in the desktop app.",
                    ),
                ),
            );
        }
        PlanResult::Ready(plan) => plan,
    };

    if !plan.blocked_reasons.is_empty() {
        let msg = plan.blocked_reasons.join("; ");
        if json {
            return CliOutput::with_json(
                exit_code::CONFLICT_OR_BLOCKED,
                &SwitchResponseDto {
                    ok: false,
                    dry_run,
                    action: "switch",
                    profile_id: Some(profile.id.clone()),
                    profile_name: Some(profile.name.clone()),
                    changed: false,
                    broadcast: None,
                    diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                    conflict_keys: Vec::new(),
                    blocked_reasons: plan.blocked_reasons.clone(),
                    message: msg,
                },
            );
        }
        let mut err = String::from(tr(
            "存在阻止项，无法切换方案：\n",
            "Blocked; cannot switch profile:\n",
        ));
        for r in &plan.blocked_reasons {
            err.push_str(&format!("  - {}\n", r));
        }
        return CliOutput::err(exit_code::CONFLICT_OR_BLOCKED, err);
    }

    let already_same = current
        .as_ref()
        .is_some_and(|a| a.profile_id == profile.id && a.revision == profile.revision)
        && plan.diffs.is_empty();

    if already_same {
        let msg = if is_en() {
            format!("Profile \"{}\" is already active; no changes.", profile.name)
        } else {
            format!("方案「{}」已处于启用状态，无变更。", profile.name)
        };
        if json {
            return CliOutput::with_json(
                exit_code::OK,
                &SwitchResponseDto {
                    ok: true,
                    dry_run,
                    action: "switch",
                    profile_id: Some(profile.id.clone()),
                    profile_name: Some(profile.name.clone()),
                    changed: false,
                    broadcast: None,
                    diffs: Vec::new(),
                    conflict_keys: Vec::new(),
                    blocked_reasons: Vec::new(),
                    message: msg,
                },
            );
        }
        return CliOutput::ok(format!("{}\n", msg));
    }

    if dry_run {
        let msg = if is_en() {
            format!(
                "Preview: switching to \"{}\" will apply {} key change(s) (dry-run, not written)",
                profile.name,
                plan.diffs.len()
            )
        } else {
            format!(
                "预览：切换到方案「{}」将执行 {} 项变更（未写入）",
                profile.name,
                plan.diffs.len()
            )
        };
        if json {
            return CliOutput::with_json(
                exit_code::OK,
                &SwitchResponseDto {
                    ok: true,
                    dry_run: true,
                    action: "switch",
                    profile_id: Some(profile.id.clone()),
                    profile_name: Some(profile.name.clone()),
                    changed: false,
                    broadcast: None,
                    diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                    conflict_keys: Vec::new(),
                    blocked_reasons: Vec::new(),
                    message: msg,
                },
            );
        }
        let mut out = format!("{}\n", msg);
        out.push_str(&format_diffs_text(&plan.diffs));
        return CliOutput::ok(out);
    }

    let summary = if is_en() {
        format!("CLI apply profile \"{}\"", profile.name)
    } else {
        format!("CLI 应用方案「{}」", profile.name)
    };
    let outcome = match execute_plan(&plan, HistoryActionKind::Apply, summary, env, storage) {
        Ok(o) => o,
        Err(e) => {
            let msg = e.to_string();
            if json {
                return CliOutput::with_json(
                    exit_code::ERROR,
                    &SwitchResponseDto {
                        ok: false,
                        dry_run: false,
                        action: "switch",
                        profile_id: Some(profile.id.clone()),
                        profile_name: Some(profile.name.clone()),
                        changed: false,
                        broadcast: None,
                        diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                        conflict_keys: Vec::new(),
                        blocked_reasons: Vec::new(),
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Switch failed: {}\n", msg)
                } else {
                    format!("切换失败：{}\n", msg)
                },
            );
        }
    };

    if let Some(err_msg) = outcome.error_message {
        if json {
            return CliOutput::with_json(
                exit_code::ERROR,
                &SwitchResponseDto {
                    ok: false,
                    dry_run: false,
                    action: "switch",
                    profile_id: Some(profile.id.clone()),
                    profile_name: Some(profile.name.clone()),
                    changed: false,
                    broadcast: Some(broadcast_label(&outcome.broadcast)),
                    diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                    conflict_keys: outcome
                        .rollback_conflicts
                        .iter()
                        .map(|c| c.key.clone())
                        .collect(),
                    blocked_reasons: Vec::new(),
                    message: err_msg,
                },
            );
        }
        return CliOutput::err(
            exit_code::ERROR,
            if is_en() {
                format!("Switch failed: {}\n", err_msg)
            } else {
                format!("切换失败：{}\n", err_msg)
            },
        );
    }

    let msg = if is_en() {
        format!(
            "Switched to profile \"{}\" ({} key change(s)). New terminals and processes will pick up the updated environment.",
            profile.name,
            plan.diffs.len()
        )
    } else {
        format!(
            "已切换到方案「{}」（共 {} 项变更）。新启动的终端和进程将自动生效。",
            profile.name,
            plan.diffs.len()
        )
    };
    if json {
        return CliOutput::with_json(
            exit_code::OK,
            &SwitchResponseDto {
                ok: true,
                dry_run: false,
                action: "switch",
                profile_id: Some(profile.id.clone()),
                profile_name: Some(profile.name.clone()),
                changed: true,
                broadcast: Some(broadcast_label(&outcome.broadcast)),
                diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                conflict_keys: Vec::new(),
                blocked_reasons: Vec::new(),
                message: msg,
            },
        );
    }

    let mut out = format!("{}\n", msg);
    if !plan.diffs.is_empty() {
        out.push_str(&format_diffs_text(&plan.diffs));
    }
    if !matches!(outcome.broadcast, BroadcastResult::Sent) {
        if is_en() {
            out.push_str(&format!(
                "Note: WM_SETTINGCHANGE broadcast status: {}\n",
                broadcast_label(&outcome.broadcast)
            ));
        } else {
            out.push_str(&format!(
                "提示：WM_SETTINGCHANGE 广播状态：{}\n",
                broadcast_label(&outcome.broadcast)
            ));
        }
    }
    CliOutput::ok(out)
}

fn cmd_deactivate(
    storage: &Storage,
    env: &dyn EnvStore,
    dry_run: bool,
    keep_external: bool,
    json: bool,
) -> CliOutput {
    if let Ok(Some(pending)) = storage.load_pending_recovery() {
        let msg = if is_en() {
            format!(
                "Unfinished recovery record ({}). Complete recovery before deactivating.",
                pending.operation
            )
        } else {
            format!(
                "存在未完成的异常恢复记录（{}），请先完成恢复后再停用方案。",
                pending.operation
            )
        };
        if json {
            return CliOutput::with_json(
                exit_code::CONFLICT_OR_BLOCKED,
                &SwitchResponseDto {
                    ok: false,
                    dry_run,
                    action: "deactivate",
                    profile_id: None,
                    profile_name: None,
                    changed: false,
                    broadcast: None,
                    diffs: Vec::new(),
                    conflict_keys: Vec::new(),
                    blocked_reasons: vec![msg.clone()],
                    message: msg,
                },
            );
        }
        return CliOutput::err(
            exit_code::CONFLICT_OR_BLOCKED,
            if is_en() {
                format!("Error: {}\n", msg)
            } else {
                format!("错误：{}\n", msg)
            },
        );
    }

    let current = match storage.load_applied_state() {
        Ok(Some(a)) => a,
        Ok(None) => {
            let msg = tr(
                "当前未启用任何方案，无需停用。",
                "No active profile to deactivate.",
            )
            .to_string();
            if json {
                return CliOutput::with_json(
                    exit_code::OK,
                    &SwitchResponseDto {
                        ok: true,
                        dry_run,
                        action: "deactivate",
                        profile_id: None,
                        profile_name: None,
                        changed: false,
                        broadcast: None,
                        diffs: Vec::new(),
                        conflict_keys: Vec::new(),
                        blocked_reasons: Vec::new(),
                        message: msg,
                    },
                );
            }
            return CliOutput::ok(format!("{}\n", msg));
        }
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to load applied state: {}\n", e)
                } else {
                    format!("读取当前状态失败：{}\n", e)
                },
            )
        }
    };

    if keep_external {
        return cmd_deactivate_keep_external(&current, storage, env, dry_run, json);
    }

    let plan_res = match plan_deactivate(&current, env) {
        Ok(r) => r,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to plan deactivation: {}\n", e)
                } else {
                    format!("规划停用失败：{}\n", e)
                },
            )
        }
    };

    let plan = match plan_res {
        PlanResult::Conflicts(conflicts) => {
            let msg = if is_en() {
                format!(
                    "Detected {} external modification conflict(s); deactivation aborted",
                    conflicts.len()
                )
            } else {
                format!("检测到 {} 项外部修改冲突，已中止停用", conflicts.len())
            };
            if json {
                return CliOutput::with_json(
                    exit_code::CONFLICT_OR_BLOCKED,
                    &SwitchResponseDto {
                        ok: false,
                        dry_run,
                        action: "deactivate",
                        profile_id: Some(current.profile_id.clone()),
                        profile_name: Some(current.profile_name.clone()),
                        changed: false,
                        broadcast: None,
                        diffs: Vec::new(),
                        conflict_keys: conflicts.iter().map(|c| c.key.clone()).collect(),
                        blocked_reasons: Vec::new(),
                        message: msg,
                    },
                );
            }
            return CliOutput::err(
                exit_code::CONFLICT_OR_BLOCKED,
                format_conflicts_text(
                    &conflicts,
                    tr(
                        "可加上 `--keep-external` 停用并保留外部改动。",
                        "Pass `--keep-external` to deactivate while keeping external changes.",
                    ),
                ),
            );
        }
        PlanResult::Ready(plan) => plan,
    };

    if dry_run {
        let msg = if is_en() {
            format!(
                "Preview: deactivating \"{}\" will restore {} key(s) (dry-run, not written)",
                current.profile_name,
                plan.diffs.len()
            )
        } else {
            format!(
                "预览：停用方案「{}」将恢复 {} 项变量（未写入）",
                current.profile_name,
                plan.diffs.len()
            )
        };
        if json {
            return CliOutput::with_json(
                exit_code::OK,
                &SwitchResponseDto {
                    ok: true,
                    dry_run: true,
                    action: "deactivate",
                    profile_id: Some(current.profile_id.clone()),
                    profile_name: Some(current.profile_name.clone()),
                    changed: false,
                    broadcast: None,
                    diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                    conflict_keys: Vec::new(),
                    blocked_reasons: Vec::new(),
                    message: msg,
                },
            );
        }
        let mut out = format!("{}\n", msg);
        out.push_str(&format_diffs_text(&plan.diffs));
        return CliOutput::ok(out);
    }

    let summary = if is_en() {
        format!("CLI deactivate profile \"{}\"", current.profile_name)
    } else {
        format!("CLI 停用方案「{}」", current.profile_name)
    };
    let outcome = match execute_plan(&plan, HistoryActionKind::Deactivate, summary, env, storage) {
        Ok(o) => o,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Deactivation failed: {}\n", e)
                } else {
                    format!("停用失败：{}\n", e)
                },
            )
        }
    };

    if let Some(err_msg) = outcome.error_message {
        if json {
            return CliOutput::with_json(
                exit_code::ERROR,
                &SwitchResponseDto {
                    ok: false,
                    dry_run: false,
                    action: "deactivate",
                    profile_id: Some(current.profile_id.clone()),
                    profile_name: Some(current.profile_name.clone()),
                    changed: false,
                    broadcast: Some(broadcast_label(&outcome.broadcast)),
                    diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                    conflict_keys: outcome
                        .rollback_conflicts
                        .iter()
                        .map(|c| c.key.clone())
                        .collect(),
                    blocked_reasons: Vec::new(),
                    message: err_msg,
                },
            );
        }
        return CliOutput::err(
            exit_code::ERROR,
            if is_en() {
                format!("Deactivation failed: {}\n", err_msg)
            } else {
                format!("停用失败：{}\n", err_msg)
            },
        );
    }

    let msg = if is_en() {
        format!(
            "Deactivated profile \"{}\" ({} key(s) restored). New terminals and processes will pick up the restored environment.",
            current.profile_name,
            plan.diffs.len()
        )
    } else {
        format!(
            "已停用方案「{}」（已恢复 {} 项变量）。新启动的终端和进程将自动生效。",
            current.profile_name,
            plan.diffs.len()
        )
    };
    if json {
        return CliOutput::with_json(
            exit_code::OK,
            &SwitchResponseDto {
                ok: true,
                dry_run: false,
                action: "deactivate",
                profile_id: Some(current.profile_id.clone()),
                profile_name: Some(current.profile_name.clone()),
                changed: true,
                broadcast: Some(broadcast_label(&outcome.broadcast)),
                diffs: plan.diffs.iter().map(diff_to_dto).collect(),
                conflict_keys: Vec::new(),
                blocked_reasons: Vec::new(),
                message: msg,
            },
        );
    }

    let mut out = format!("{}\n", msg);
    if !plan.diffs.is_empty() {
        out.push_str(&format_diffs_text(&plan.diffs));
    }
    CliOutput::ok(out)
}

fn cmd_deactivate_keep_external(
    current: &AppliedState,
    storage: &Storage,
    env: &dyn EnvStore,
    dry_run: bool,
    json: bool,
) -> CliOutput {
    let conflicts = match detect_conflicts(current, env) {
        Ok(c) => c,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Failed to check conflicts: {}\n", e)
                } else {
                    format!("检查冲突失败：{}\n", e)
                },
            )
        }
    };

    if dry_run {
        let mut restore_count = 0usize;
        let mut details = String::new();
        for m in current.managed_keys.values() {
            let cur = match env.read_user_value(&m.key) {
                Ok(v) => v,
                Err(e) => {
                    return CliOutput::err(
                        exit_code::ERROR,
                        if is_en() {
                            format!("Failed to read variable: {}\n", e)
                        } else {
                            format!("读取变量失败：{}\n", e)
                        },
                    )
                }
            };
            if cur == m.expected {
                if cur != m.baseline {
                    restore_count += 1;
                    details.push_str(&format!(
                        "  [{}] {}\n",
                        tr("恢复原基线", "Restore Baseline"),
                        m.key
                    ));
                }
            } else {
                details.push_str(&format!(
                    "  [{}] {}\n",
                    tr("保留外部改动", "Keep External"),
                    m.key
                ));
            }
        }
        let msg = if is_en() {
            format!(
                "Preview: deactivating \"{}\" will keep {} external change(s) and restore {} key(s) (dry-run, not written)",
                current.profile_name,
                conflicts.len(),
                restore_count
            )
        } else {
            format!(
                "预览：停用方案「{}」并保留 {} 项外部改动，恢复 {} 项变量（未写入）",
                current.profile_name,
                conflicts.len(),
                restore_count
            )
        };
        if json {
            return CliOutput::with_json(
                exit_code::OK,
                &SwitchResponseDto {
                    ok: true,
                    dry_run: true,
                    action: "deactivate",
                    profile_id: Some(current.profile_id.clone()),
                    profile_name: Some(current.profile_name.clone()),
                    changed: false,
                    broadcast: None,
                    diffs: Vec::new(),
                    conflict_keys: conflicts.iter().map(|c| c.key.clone()).collect(),
                    blocked_reasons: Vec::new(),
                    message: msg,
                },
            );
        }
        let mut out = format!("{}\n", msg);
        if !details.is_empty() {
            out.push_str(&details);
        }
        return CliOutput::ok(out);
    }

    let outcome = match resolve_conflicts_deactivate_keep_external(current, env, storage) {
        Ok(o) => o,
        Err(e) => {
            return CliOutput::err(
                exit_code::ERROR,
                if is_en() {
                    format!("Deactivation failed: {}\n", e)
                } else {
                    format!("停用失败：{}\n", e)
                },
            )
        }
    };

    if let Some(err_msg) = outcome.error_message {
        if json {
            return CliOutput::with_json(
                exit_code::ERROR,
                &SwitchResponseDto {
                    ok: false,
                    dry_run: false,
                    action: "deactivate",
                    profile_id: Some(current.profile_id.clone()),
                    profile_name: Some(current.profile_name.clone()),
                    changed: false,
                    broadcast: Some(broadcast_label(&outcome.broadcast)),
                    diffs: Vec::new(),
                    conflict_keys: outcome
                        .rollback_conflicts
                        .iter()
                        .map(|c| c.key.clone())
                        .collect(),
                    blocked_reasons: Vec::new(),
                    message: err_msg,
                },
            );
        }
        return CliOutput::err(
            exit_code::ERROR,
            if is_en() {
                format!("Deactivation failed: {}\n", err_msg)
            } else {
                format!("停用失败：{}\n", err_msg)
            },
        );
    }

    let msg = if is_en() {
        format!(
            "Deactivated profile \"{}\" while keeping {} external change(s).",
            current.profile_name,
            conflicts.len()
        )
    } else {
        format!(
            "已停用方案「{}」并保留 {} 项外部改动。",
            current.profile_name,
            conflicts.len()
        )
    };
    if json {
        return CliOutput::with_json(
            exit_code::OK,
            &SwitchResponseDto {
                ok: true,
                dry_run: false,
                action: "deactivate",
                profile_id: Some(current.profile_id.clone()),
                profile_name: Some(current.profile_name.clone()),
                changed: true,
                broadcast: Some(broadcast_label(&outcome.broadcast)),
                diffs: Vec::new(),
                conflict_keys: conflicts.iter().map(|c| c.key.clone()).collect(),
                blocked_reasons: Vec::new(),
                message: msg,
            },
        );
    }
    CliOutput::ok(format!("{}\n", msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::engine::EngineError;
    use crate::core::model::{
        normalize_key, AppSettings, AppearanceSetting, BaselineValue, RegistryValue,
    };
    use crate::core::path::{DirInspectError, DriveKind, InspectedDir};
    use crate::i18n::Language;
    use crate::storage::key_guard::{
        configure_dpapi_mode, configure_master_password_mode_with_params,
        configure_usb_hidden_volume_mode, normalize_usb_key_id, Argon2Params, BootstrapUiPrefs,
        UsbKeyBinding,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use uuid::Uuid;

    static CLI_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct MockDpapi;
    impl CryptoProvider for MockDpapi {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
            Ok(plaintext.iter().map(|b| b ^ 0x5A).collect())
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
            Ok(ciphertext.iter().map(|b| b ^ 0x5A).collect())
        }
    }

    #[derive(Default)]
    struct MockKeyEnv {
        session_key: Mutex<Option<[u8; 32]>>,
        usb_secrets: Mutex<BTreeMap<String, [u8; 32]>>,
        next_password: Mutex<Option<String>>,
        prompts: Mutex<Vec<String>>,
        clear_count: Mutex<usize>,
    }

    impl MockKeyEnv {
        fn set_next_password(&self, pwd: &str) {
            *self.next_password.lock().unwrap() = Some(pwd.to_string());
        }

        fn insert_usb(&self, key_id: &str, secret: [u8; 32]) {
            self.usb_secrets
                .lock()
                .unwrap()
                .insert(normalize_usb_key_id(key_id), secret);
        }

        fn unplug_all_usb(&self) {
            self.usb_secrets.lock().unwrap().clear();
        }
    }

    impl CliKeyEnv for MockKeyEnv {
        fn load_session_key(&self) -> Option<Zeroizing<[u8; 32]>> {
            self.session_key.lock().unwrap().map(Zeroizing::new)
        }

        fn save_session_key(&self, session_key: &[u8; 32]) -> Result<(), String> {
            *self.session_key.lock().unwrap() = Some(*session_key);
            Ok(())
        }

        fn clear_session_keys(&self) {
            *self.session_key.lock().unwrap() = None;
            *self.clear_count.lock().unwrap() += 1;
        }

        fn find_usb_secret(&self, key_id: &str) -> Option<Zeroizing<[u8; 32]>> {
            self.usb_secrets
                .lock()
                .unwrap()
                .get(&normalize_usb_key_id(key_id))
                .copied()
                .map(Zeroizing::new)
        }

        fn prompt_master_password(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
            self.prompts.lock().unwrap().push(prompt.to_string());
            self.next_password
                .lock()
                .unwrap()
                .take()
                .map(Zeroizing::new)
                .ok_or_else(|| "no mocked password input configured".to_string())
        }
    }

    #[derive(Default)]
    struct TestEnvStore {
        user: Mutex<BTreeMap<String, RegistryValue>>,
    }

    impl EnvStore for TestEnvStore {
        fn read_user_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
            Ok(self
                .user
                .lock()
                .unwrap()
                .get(&normalize_key(key))
                .cloned()
                .map(BaselineValue::Present)
                .unwrap_or(BaselineValue::Missing))
        }

        fn read_system_value(&self, _key: &str) -> Result<BaselineValue, EngineError> {
            Ok(BaselineValue::Missing)
        }

        fn list_user_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
            Ok(self.user.lock().unwrap().clone())
        }

        fn list_system_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
            Ok(BTreeMap::new())
        }

        fn write_user_value(&self, val: &RegistryValue) -> Result<(), EngineError> {
            self.user
                .lock()
                .unwrap()
                .insert(normalize_key(&val.name), val.clone());
            Ok(())
        }

        fn delete_user_value(&self, key: &str) -> Result<(), EngineError> {
            self.user.lock().unwrap().remove(&normalize_key(key));
            Ok(())
        }

        fn write_system_value(&self, _val: &RegistryValue) -> Result<(), EngineError> {
            Ok(())
        }

        fn delete_system_value(&self, _key: &str) -> Result<(), EngineError> {
            Ok(())
        }

        fn broadcast_setting_change(&self) -> BroadcastResult {
            BroadcastResult::Sent
        }

        fn read_effective_env_block(&self) -> Result<BTreeMap<String, String>, EngineError> {
            Ok(BTreeMap::new())
        }
    }

    struct TestPathInspector;
    impl PathInspector for TestPathInspector {
        fn inspect_dir(&self, path: &str) -> Result<InspectedDir, DirInspectError> {
            Ok(InspectedDir {
                canonical_path: path.to_string(),
                identity: path.to_ascii_lowercase(),
                drive_kind: DriveKind::Fixed,
                has_reparse_point_in_chain: false,
                writable_by_broad_users: false,
                ancestor_replaceable_by_broad_users: false,
                permission_check_reliable: true,
            })
        }

        fn resolve_existing_identity(&self, entry: &str) -> Option<(String, String)> {
            Some((entry.to_string(), entry.to_ascii_lowercase()))
        }

        fn find_command_in_dir(&self, _dir: &str, _cmd: &str) -> Option<String> {
            None
        }
    }

    fn to_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn make_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("switchenv_cli_{}_{}", tag, Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_args_and_help_text_support_unlock_and_lock() {
        let _guard = CLI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        assert_eq!(
            parse_args(&to_args(&["unlock"])).unwrap(),
            Command::Unlock { json: false }
        );
        assert_eq!(
            parse_args(&to_args(&["unlock", "--json"])).unwrap(),
            Command::Unlock { json: true }
        );
        assert_eq!(
            parse_args(&to_args(&["lock"])).unwrap(),
            Command::Lock { json: false }
        );
        assert_eq!(
            parse_args(&to_args(&["lock", "--json"])).unwrap(),
            Command::Lock { json: true }
        );

        assert!(parse_args(&to_args(&["unlock", "extra"])).is_err());
        assert!(parse_args(&to_args(&["unlock", "--dry-run"])).is_err());
        assert!(parse_args(&to_args(&["unlock", "--keep-external"])).is_err());
        assert!(parse_args(&to_args(&["lock", "extra"])).is_err());
        assert!(parse_args(&to_args(&["lock", "--dry-run"])).is_err());

        set_language(Language::ZhCn);
        let zh_help = help_text();
        assert!(zh_help.contains("unlock"));
        assert!(zh_help.contains("lock"));
        assert!(zh_help.contains("主密码"));
        assert!(zh_help.contains("U 盘"));

        set_language(Language::En);
        let en_help = help_text();
        assert!(en_help.contains("unlock"));
        assert!(en_help.contains("lock"));
        assert!(en_help.contains("master password"));
        assert!(en_help.contains("USB"));

        set_language(Language::ZhCn);
    }

    #[test]
    fn master_password_mode_blocks_when_locked_and_unlocks_session() {
        let _guard = CLI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_language(Language::ZhCn);

        let dir = make_temp_dir("mpwd");
        let db_path = dir.join("switchenv.db");
        let key_path = dir.join("pqc_master.key");
        let dpapi: Arc<dyn CryptoProvider> = Arc::new(MockDpapi);

        let setup = configure_master_password_mode_with_params(
            &key_path,
            None,
            "CorrectHorseBatteryStaple",
            Some("猫咪名字".to_string()),
            Some(BootstrapUiPrefs {
                language: Some(Language::ZhCn),
                appearance: AppearanceSetting::default(),
                run_as_admin: false,
            }),
            dpapi.clone(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();

        {
            let storage = Storage::open_path(&db_path, Arc::new(setup.pqc)).unwrap();
            let mut settings = AppSettings::default();
            settings.cli_enabled = true;
            settings.language = Some(Language::ZhCn);
            storage.save_settings(&settings).unwrap();
            storage
                .create_profile("开发环境", "", "SECRET_TOKEN=never_show_me", Vec::new())
                .unwrap();
        }

        let key_env = MockKeyEnv::default();
        let env_store = TestEnvStore::default();

        // 1. Locked text output -> exit code 2 on stderr
        let locked_txt = run_cli_entry_with_deps(
            &to_args(&["list"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(locked_txt.exit_code, exit_code::CONFLICT_OR_BLOCKED);
        assert!(locked_txt.stdout.is_empty());
        assert!(locked_txt.stderr.contains("switchenv-cli unlock"));
        assert!(locked_txt.stderr.contains("猫咪名字"));

        // 2. Locked JSON output -> exit code 2 on stdout with structured schema
        let locked_json = run_cli_entry_with_deps(
            &to_args(&["status", "--json"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(locked_json.exit_code, exit_code::CONFLICT_OR_BLOCKED);
        assert!(locked_json.stderr.is_empty());
        let v: serde_json::Value = serde_json::from_str(&locked_json.stdout).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"], "locked");
        assert_eq!(v["mode"], "master_password");
        assert_eq!(v["hint"], "猫咪名字");
        assert!(v["message"].as_str().unwrap().contains("switchenv-cli unlock"));

        // 3. Wrong master password -> exit code 1, session key remains empty
        key_env.set_next_password("WrongPassword!");
        let bad_unlock = run_cli_entry_with_deps(
            &to_args(&["unlock"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(bad_unlock.exit_code, exit_code::ERROR);
        assert!(key_env.load_session_key().is_none());

        // 4. Correct master password -> exit code 0, caches volatile session key
        key_env.set_next_password("CorrectHorseBatteryStaple");
        let ok_unlock = run_cli_entry_with_deps(
            &to_args(&["unlock"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(ok_unlock.exit_code, exit_code::OK);
        assert!(key_env.load_session_key().is_some());
        assert!(key_env.prompts.lock().unwrap().last().unwrap().contains("猫咪名字"));

        // 5. Unlock again while already unlocked does not prompt for password
        let prompt_count_before = key_env.prompts.lock().unwrap().len();
        let already = run_cli_entry_with_deps(
            &to_args(&["unlock", "--json"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(already.exit_code, exit_code::OK);
        assert_eq!(key_env.prompts.lock().unwrap().len(), prompt_count_before);
        let av: serde_json::Value = serde_json::from_str(&already.stdout).unwrap();
        assert_eq!(av["ok"], true);
        assert_eq!(av["already_unlocked"], true);

        // 6. Regular commands now succeed silently using the cached session key
        let list_ok = run_cli_entry_with_deps(
            &to_args(&["list"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(list_ok.exit_code, exit_code::OK);
        assert!(list_ok.stdout.contains("开发环境"));
        assert!(!list_ok.stdout.contains("never_show_me"));

        let sw_ok = run_cli_entry_with_deps(
            &to_args(&["use", "开发环境"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(sw_ok.exit_code, exit_code::OK);
        assert!(sw_ok.stdout.contains("SECRET_TOKEN"));
        assert!(!sw_ok.stdout.contains("never_show_me"));

        // 7. `lock` clears cached session key and re-locks subsequent commands
        let lock_out = run_cli_entry_with_deps(
            &to_args(&["lock", "--json"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(lock_out.exit_code, exit_code::OK);
        assert!(key_env.load_session_key().is_none());
        let lv: serde_json::Value = serde_json::from_str(&lock_out.stdout).unwrap();
        assert_eq!(lv["ok"], true);
        assert_eq!(lv["locked"], true);

        let after_lock = run_cli_entry_with_deps(
            &to_args(&["status"]),
            &db_path,
            &key_path,
            dpapi,
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(after_lock.exit_code, exit_code::CONFLICT_OR_BLOCKED);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn usb_hidden_volume_mode_checks_hardware_key_and_formats_key_id() {
        let _guard = CLI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_language(Language::En);

        let dir = make_temp_dir("usb");
        let db_path = dir.join("switchenv.db");
        let key_path = dir.join("pqc_master.key");
        let dpapi: Arc<dyn CryptoProvider> = Arc::new(MockDpapi);

        let setup = configure_usb_hidden_volume_mode(
            &key_path,
            None,
            UsbKeyBinding::GenerateNew,
            Some("SanDisk Key".to_string()),
            Some(BootstrapUiPrefs {
                language: Some(Language::En),
                appearance: AppearanceSetting::Dark,
                run_as_admin: false,
            }),
            dpapi.clone(),
        )
        .unwrap();
        let expected_formatted_id = setup.formatted_key_id();

        {
            let storage = Storage::open_path(&db_path, Arc::new(setup.pqc)).unwrap();
            let mut settings = AppSettings::default();
            settings.cli_enabled = true;
            settings.language = Some(Language::En);
            storage.save_settings(&settings).unwrap();
            storage
                .create_profile("Staging", "", "STAGE_SECRET=top_secret", Vec::new())
                .unwrap();
        }

        let key_env = MockKeyEnv::default();
        let env_store = TestEnvStore::default();

        // 1. Unplugged USB -> regular commands and `unlock` return exit code 2 with formatted Key ID
        let blocked_json = run_cli_entry_with_deps(
            &to_args(&["list", "--json"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(blocked_json.exit_code, exit_code::CONFLICT_OR_BLOCKED);
        let bv: serde_json::Value = serde_json::from_str(&blocked_json.stdout).unwrap();
        assert_eq!(bv["ok"], false);
        assert_eq!(bv["error"], "locked");
        assert_eq!(bv["mode"], "usb_hidden_volume");
        assert_eq!(bv["key_id"], expected_formatted_id);
        assert!(bv["message"]
            .as_str()
            .unwrap()
            .contains(&expected_formatted_id));

        let unlock_missing = run_cli_entry_with_deps(
            &to_args(&["unlock"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(unlock_missing.exit_code, exit_code::CONFLICT_OR_BLOCKED);
        assert!(unlock_missing.stderr.contains(&expected_formatted_id));

        // 2. Mismatched USB secret -> still blocked (exit code 2)
        key_env.insert_usb(&setup.key_id, [0xAA; 32]);
        let wrong_usb = run_cli_entry_with_deps(
            &to_args(&["list"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(wrong_usb.exit_code, exit_code::CONFLICT_OR_BLOCKED);

        // 3. Matching USB plugged in -> `unlock` and `list` succeed (exit code 0)
        key_env.insert_usb(&setup.key_id, *setup.usb_secret);
        let unlock_ok = run_cli_entry_with_deps(
            &to_args(&["unlock", "--json"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(unlock_ok.exit_code, exit_code::OK);
        let uv: serde_json::Value = serde_json::from_str(&unlock_ok.stdout).unwrap();
        assert_eq!(uv["ok"], true);
        assert_eq!(uv["mode"], "usb_hidden_volume");
        assert_eq!(uv["key_id"], expected_formatted_id);

        let list_ok = run_cli_entry_with_deps(
            &to_args(&["list"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(list_ok.exit_code, exit_code::OK);
        assert!(list_ok.stdout.contains("Staging"));
        assert!(!list_ok.stdout.contains("top_secret"));

        // 4. `lock` in USB mode instructs user to unplug the USB hardware key physically
        let lock_usb = run_cli_entry_with_deps(
            &to_args(&["lock"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(lock_usb.exit_code, exit_code::OK);
        assert!(lock_usb.stdout.contains("unplug"));
        assert!(lock_usb.stdout.contains(&expected_formatted_id));

        // 5. Physically unplugging USB locks immediately
        key_env.unplug_all_usb();
        let after_unplug = run_cli_entry_with_deps(
            &to_args(&["status"]),
            &db_path,
            &key_path,
            dpapi,
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(after_unplug.exit_code, exit_code::CONFLICT_OR_BLOCKED);

        set_language(Language::ZhCn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dpapi_mode_unlock_and_lock_commands_work_cleanly() {
        let _guard = CLI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_language(Language::ZhCn);

        let dir = make_temp_dir("dpapi");
        let db_path = dir.join("switchenv.db");
        let key_path = dir.join("pqc_master.key");
        let dpapi: Arc<dyn CryptoProvider> = Arc::new(MockDpapi);

        let (pqc, _) = configure_dpapi_mode(
            &key_path,
            None,
            Some(BootstrapUiPrefs {
                language: Some(Language::ZhCn),
                appearance: AppearanceSetting::Light,
                run_as_admin: false,
            }),
            dpapi.clone(),
        )
        .unwrap();

        {
            let storage = Storage::open_path(&db_path, Arc::new(pqc)).unwrap();
            let mut settings = AppSettings::default();
            settings.cli_enabled = true;
            storage.save_settings(&settings).unwrap();
        }

        let key_env = MockKeyEnv::default();
        let env_store = TestEnvStore::default();

        let u = run_cli_entry_with_deps(
            &to_args(&["unlock"]),
            &db_path,
            &key_path,
            dpapi.clone(),
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(u.exit_code, exit_code::OK);
        assert!(u.stdout.contains("DPAPI"));

        let l = run_cli_entry_with_deps(
            &to_args(&["lock"]),
            &db_path,
            &key_path,
            dpapi,
            &key_env,
            &env_store,
            &TestPathInspector,
        );
        assert_eq!(l.exit_code, exit_code::OK);
        assert_eq!(*key_env.clear_count.lock().unwrap(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
