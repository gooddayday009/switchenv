use crate::core::engine::{
    detect_conflicts, execute_plan, plan_apply_profile, plan_deactivate,
    resolve_conflicts_deactivate_keep_external, BroadcastResult, EnvStore, PlanResult, StateStore,
};
use crate::core::model::{AppliedState, ConflictItem, DiffItem, HistoryActionKind, Profile};
use crate::core::parser::parse_profile_text_with_path;
use crate::core::path::PathInspector;
use crate::i18n::{is_en, set_language, tr};
use crate::storage::Storage;
use serde::Serialize;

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
  switchenv-cli list\n\
  switchenv-cli status --json\n\
  switchenv-cli use \"Development\" --dry-run\n\
  switchenv-cli use \"Development\"\n\
  switchenv-cli off\n"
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
  switchenv-cli list\n\
  switchenv-cli status --json\n\
  switchenv-cli use \"开发环境\" --dry-run\n\
  switchenv-cli use \"开发环境\"\n\
  switchenv-cli off\n"
        )
    }
}

impl Command {
    fn wants_json(&self) -> bool {
        match self {
            Command::List { json }
            | Command::Status { json }
            | Command::Switch { json, .. }
            | Command::Deactivate { json, .. } => *json,
            Command::Help | Command::Version => false,
        }
    }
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
        Command::List { json } => cmd_list(storage, env, json),
        Command::Status { json } => cmd_status(storage, env, json),
        Command::Switch {
            target,
            dry_run,
            json,
        } => cmd_switch(storage, env, inspector, &target, dry_run, json),
        Command::Deactivate {
            dry_run,
            keep_external,
            json,
        } => cmd_deactivate(storage, env, dry_run, keep_external, json),
    }
}

#[derive(Serialize)]
struct CliDisabledDto {
    ok: bool,
    cli_enabled: bool,
    message: String,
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
