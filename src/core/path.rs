use crate::core::model::{BaselineValue, RegType, RegistryValue};
use crate::i18n::{is_en, tr};
use std::collections::{BTreeMap, HashSet};

/// Common developer tools checked statically in Path hit preview (never executed).
pub const MONITORED_COMMANDS: &[&str] = &[
    "java", "javac", "node", "npm", "python", "git", "go", "cargo", "rustc", "dotnet", "mvn",
    "gradle",
];

/// Max length for an environment variable value (8,191 characters).
pub const MAX_ENV_VALUE_LEN: usize = 8_191;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveKind {
    Fixed,
    Removable,
    Remote,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedDir {
    /// Canonical resolved path (e.g. from GetFinalPathNameByHandleW).
    pub canonical_path: String,
    /// Stable directory identity string (e.g. volume serial + file index or lowercased canonical path).
    pub identity: String,
    pub drive_kind: DriveKind,
    pub has_reparse_point_in_chain: bool,
    pub writable_by_broad_users: bool,
    pub ancestor_replaceable_by_broad_users: bool,
    pub permission_check_reliable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirInspectError {
    NotFound,
    NotADirectory,
    Unreadable(String),
}

/// Platform abstraction for inspecting directories and scanning executables without running them.
pub trait PathInspector: Send + Sync {
    /// Inspect a candidate directory path with full security checks.
    fn inspect_dir(&self, path: &str) -> Result<InspectedDir, DirInspectError>;

    /// Try to resolve an existing Path entry (best-effort) to its canonical identity.
    /// Returns None if the entry is empty, contains unexpanded `%VAR%`, or does not exist.
    fn resolve_existing_identity(&self, entry: &str) -> Option<(String, String)>;

    /// Check if `dir` contains an executable matching `cmd` (using PATHEXT extensions, static file check only).
    fn find_command_in_dir(&self, dir: &str, cmd: &str) -> Option<String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathEntryStatus {
    Valid {
        canonical_path: String,
        identity: String,
    },
    Duplicate {
        reason: String,
        identity: String,
    },
    Blocked {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEntryValidation {
    pub raw: String,
    pub status: PathEntryStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandHitChange {
    pub command: String,
    pub before_hit: Option<String>,
    pub after_hit: Option<String>,
    pub changed: bool,
    pub system_shadows_new: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPreview {
    pub validations: Vec<PathEntryValidation>,
    /// Valid, non-duplicate entries that will actually be prepended to user Path.
    pub effective_prepend: Vec<String>,
    /// Map of effective entry -> directory identity (for confirmation binding).
    pub dir_identities: BTreeMap<String, String>,
    pub system_entries: Vec<String>,
    pub user_entries: Vec<String>,
    pub command_hits: Vec<CommandHitChange>,
    pub unresolved_existing_entries: Vec<String>,
    pub has_blocking_errors: bool,
    /// Composed new user Path string (or None if no effective prepend entries).
    pub composed_user_path: Option<String>,
    /// Candidate length error if composed user Path exceeds Windows limits.
    pub length_error: Option<String>,
}

impl PathPreview {
    /// Stable fingerprint of command hit results for confirmation binding.
    pub fn command_hits_fingerprint(&self) -> String {
        self.command_hits
            .iter()
            .map(|c| {
                format!(
                    "{}:{}->{}",
                    c.command,
                    c.before_hit.as_deref().unwrap_or("-"),
                    c.after_hit.as_deref().unwrap_or("-")
                )
            })
            .collect::<Vec<_>>()
            .join("|")
    }
}

/// Pure syntactic validation per PATH-DESIGN.md.
pub fn validate_path_syntax(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(tr("路径不能为空", "Path cannot be empty").to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(tr("路径包含控制字符", "Path contains control characters").to_string());
    }
    if trimmed.contains(';') {
        return Err(tr(
            "单个目录项不能包含分号 `;`",
            "Directory entry cannot contain semicolon `;`",
        )
        .to_string());
    }
    if trimmed.contains('"') {
        return Err(tr(
            "目录项不能包含引号 `\"`",
            "Directory entry cannot contain quotes `\"`",
        )
        .to_string());
    }
    if trimmed.contains('%') {
        return Err(tr(
            "新增目录不支持 `%VAR%` 引用，请使用真实本地目录",
            "Prepend entries cannot contain `%VAR%` references; use an actual local directory",
        )
        .to_string());
    }
    if trimmed.starts_with(r"\\?\") || trimmed.starts_with(r"\\.\") {
        return Err(tr(
            "不支持设备路径（\\\\?\\ 或 \\\\.\\）",
            "Device paths (\\\\?\\ or \\\\.\\) are not supported",
        )
        .to_string());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(tr("不支持 UNC 网络路径", "UNC network paths are not supported").to_string());
    }
    if trimmed.starts_with('\\') || trimmed.starts_with('/') {
        return Err(tr(
            "不支持根相对路径，请使用带盘符的完整本地路径",
            "Root-relative paths are not supported; use a full local path with drive letter",
        )
        .to_string());
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(tr(
            "不支持相对路径，请使用带盘符的绝对路径（如 D:\\Tools\\bin）",
            "Relative paths are not supported; use an absolute path with drive letter (e.g., D:\\Tools\\bin)",
        )
        .to_string());
    }
    if bytes[2] != b'\\' && bytes[2] != b'/' {
        return Err(tr(
            "不支持盘符相对路径（如 C:tools）",
            "Drive-relative paths (e.g., C:tools) are not supported",
        )
        .to_string());
    }

    // Reject drive root like `C:\` or `C:\   `
    let after_drive = trimmed[3..].trim_matches(|c| c == '\\' || c == '/');
    if after_drive.is_empty() {
        return Err(tr(
            "不能直接将盘符根目录添加到 Path",
            "Cannot add a drive root directory directly to Path",
        )
        .to_string());
    }

    // Reject `.` or `..` path segments
    for seg in trimmed[3..].split(|c| c == '\\' || c == '/') {
        if seg == "." || seg == ".." {
            return Err(tr(
                "路径不能包含 `.` 或 `..` 相对片段",
                "Path cannot contain `.` or `..` segments",
            )
            .to_string());
        }
    }

    Ok(trimmed.to_string())
}

/// Split a raw Path string preserving empty entries (so original user Path can be inspected verbatim).
pub fn split_path_raw(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(';').map(|s| s.to_string()).collect()
}

/// Evaluate candidate Path prepend entries against system Path, user Path baseline, and OS checks.
pub fn evaluate_path_preview(
    candidate_entries: &[String],
    system_path_raw: Option<&str>,
    user_path_baseline: &BaselineValue,
    inspector: &dyn PathInspector,
) -> PathPreview {
    let system_entries = system_path_raw.map(split_path_raw).unwrap_or_default();
    let user_raw_str = match user_path_baseline {
        BaselineValue::Present(v) => v.decode_string().unwrap_or_default(),
        BaselineValue::Missing => String::new(),
    };
    let user_entries = split_path_raw(&user_raw_str);

    // Resolve existing system and user entries to detect duplicates and track unresolved entries.
    let mut existing_identities: HashSet<String> = HashSet::new();
    let mut unresolved_existing_entries = Vec::new();
    let mut system_resolved_dirs: Vec<String> = Vec::new();
    let mut user_resolved_dirs: Vec<String> = Vec::new();

    for entry in &system_entries {
        if entry.trim().is_empty() {
            continue;
        }
        if let Some((canonical, ident)) = inspector.resolve_existing_identity(entry) {
            existing_identities.insert(ident);
            system_resolved_dirs.push(canonical);
        } else {
            unresolved_existing_entries.push(format!("系统: {}", entry));
        }
    }
    for entry in &user_entries {
        if entry.trim().is_empty() {
            continue;
        }
        if let Some((canonical, ident)) = inspector.resolve_existing_identity(entry) {
            existing_identities.insert(ident);
            user_resolved_dirs.push(canonical);
        } else {
            unresolved_existing_entries.push(format!("用户: {}", entry));
        }
    }

    let mut validations = Vec::with_capacity(candidate_entries.len());
    let mut effective_prepend = Vec::new();
    let mut effective_canonical = Vec::new();
    let mut dir_identities = BTreeMap::new();
    let mut seen_new_identities: HashSet<String> = HashSet::new();
    let mut has_blocking_errors = false;

    for raw in candidate_entries {
        let normalized = match validate_path_syntax(raw) {
            Ok(s) => s,
            Err(reason) => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked { reason },
                });
                continue;
            }
        };

        let inspected = match inspector.inspect_dir(&normalized) {
            Ok(info) => info,
            Err(DirInspectError::NotFound) => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked {
                        reason: tr("目录不存在", "Directory does not exist").to_string(),
                    },
                });
                continue;
            }
            Err(DirInspectError::NotADirectory) => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked {
                        reason: tr("目标路径不是目录", "Target path is not a directory").to_string(),
                    },
                });
                continue;
            }
            Err(DirInspectError::Unreadable(e)) => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked {
                        reason: if is_en() {
                            format!("Directory metadata unreadable: {}", e)
                        } else {
                            format!("目录元数据不可读：{}", e)
                        },
                    },
                });
                continue;
            }
        };

        if inspected.has_reparse_point_in_chain {
            has_blocking_errors = true;
            validations.push(PathEntryValidation {
                raw: raw.clone(),
                status: PathEntryStatus::Blocked {
                    reason: tr(
                        "路径链包含符号链接或重解析点（已按保守规则阻止）",
                        "Path chain contains a symlink or reparse point (blocked for safety)",
                    )
                    .to_string(),
                },
            });
            continue;
        }

        match inspected.drive_kind {
            DriveKind::Fixed => {}
            DriveKind::Remote => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked {
                        reason: tr("不支持映射网络盘", "Mapped network drives are not supported")
                            .to_string(),
                    },
                });
                continue;
            }
            DriveKind::Removable => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked {
                        reason: tr("不支持可移动存储盘", "Removable drives are not supported")
                            .to_string(),
                    },
                });
                continue;
            }
            DriveKind::Other => {
                has_blocking_errors = true;
                validations.push(PathEntryValidation {
                    raw: raw.clone(),
                    status: PathEntryStatus::Blocked {
                        reason: tr(
                            "无法确认目录位于本地固定卷",
                            "Cannot confirm directory resides on a fixed local drive",
                        )
                        .to_string(),
                    },
                });
                continue;
            }
        }

        if !inspected.permission_check_reliable {
            has_blocking_errors = true;
            validations.push(PathEntryValidation {
                raw: raw.clone(),
                status: PathEntryStatus::Blocked {
                    reason: tr(
                        "无法可靠验证目录权限来源，已保守阻止",
                        "Cannot reliably verify directory ACL permissions (blocked for safety)",
                    )
                    .to_string(),
                },
            });
            continue;
        }

        if inspected.writable_by_broad_users {
            has_blocking_errors = true;
            validations.push(PathEntryValidation {
                raw: raw.clone(),
                status: PathEntryStatus::Blocked {
                    reason: tr(
                        "目录可被宽泛用户组或其他普通用户写入，存在劫持风险",
                        "Directory is writable by broad user groups (hijacking risk)",
                    )
                    .to_string(),
                },
            });
            continue;
        }

        if inspected.ancestor_replaceable_by_broad_users {
            has_blocking_errors = true;
            validations.push(PathEntryValidation {
                raw: raw.clone(),
                status: PathEntryStatus::Blocked {
                    reason: tr(
                        "路径链上的上级目录可被宽泛用户组替换或删除",
                        "An ancestor directory can be replaced or deleted by broad user groups",
                    )
                    .to_string(),
                },
            });
            continue;
        }

        // Duplicate check (notice, not blocking)
        if existing_identities.contains(&inspected.identity) {
            validations.push(PathEntryValidation {
                raw: raw.clone(),
                status: PathEntryStatus::Duplicate {
                    reason: tr(
                        "与现有系统或用户 Path 指向同一目录，本次新增将跳过以保留原顺序",
                        "Points to an existing System or User Path directory; skipped to preserve order",
                    )
                    .to_string(),
                    identity: inspected.identity,
                },
            });
            continue;
        }

        if !seen_new_identities.insert(inspected.identity.clone()) {
            validations.push(PathEntryValidation {
                raw: raw.clone(),
                status: PathEntryStatus::Duplicate {
                    reason: tr(
                        "与前面已添加的目录重复，本次新增将跳过",
                        "Duplicate of an earlier entry; skipped",
                    )
                    .to_string(),
                    identity: inspected.identity,
                },
            });
            continue;
        }

        effective_prepend.push(normalized.clone());
        effective_canonical.push(inspected.canonical_path.clone());
        dir_identities.insert(normalized, inspected.identity.clone());
        validations.push(PathEntryValidation {
            raw: raw.clone(),
            status: PathEntryStatus::Valid {
                canonical_path: inspected.canonical_path,
                identity: inspected.identity,
            },
        });
    }

    // Compose new user Path preserving original entries (including empty entries & %VAR%)
    let composed_user_path = if effective_prepend.is_empty() {
        None
    } else {
        let prefix = effective_prepend.join(";");
        let combined = match user_path_baseline {
            BaselineValue::Missing => prefix,
            BaselineValue::Present(_) => {
                if user_raw_str.is_empty() {
                    prefix
                } else {
                    format!("{};{}", prefix, user_raw_str)
                }
            }
        };
        Some(combined)
    };

    let length_error = composed_user_path.as_ref().and_then(|s| {
        if s.chars().count() > MAX_ENV_VALUE_LEN {
            has_blocking_errors = true;
            Some(if is_en() {
                format!(
                    "Composed user Path exceeds 8,191 characters (currently {})",
                    s.chars().count()
                )
            } else {
                format!(
                    "合成后的用户 Path 超过 8,191 字符限制（当前 {} 字符）",
                    s.chars().count()
                )
            })
        } else {
            None
        }
    });

    // Static command hit analysis: System -> (New Prepend) -> User
    let mut command_hits = Vec::new();
    for &cmd in MONITORED_COMMANDS {
        let sys_hit = system_resolved_dirs
            .iter()
            .find_map(|d| inspector.find_command_in_dir(d, cmd));
        let user_hit = user_resolved_dirs
            .iter()
            .find_map(|d| inspector.find_command_in_dir(d, cmd));
        let new_hit = effective_canonical
            .iter()
            .find_map(|d| inspector.find_command_in_dir(d, cmd));

        let before_hit = sys_hit.clone().or_else(|| user_hit.clone());
        let after_hit = sys_hit
            .clone()
            .or_else(|| new_hit.clone())
            .or_else(|| user_hit.clone());

        if before_hit.is_some() || after_hit.is_some() || new_hit.is_some() {
            let changed = before_hit != after_hit;
            let system_shadows_new = sys_hit.is_some() && new_hit.is_some();
            command_hits.push(CommandHitChange {
                command: cmd.to_string(),
                before_hit,
                after_hit,
                changed,
                system_shadows_new,
            });
        }
    }

    PathPreview {
        validations,
        effective_prepend,
        dir_identities,
        system_entries,
        user_entries,
        command_hits,
        unresolved_existing_entries,
        has_blocking_errors,
        composed_user_path,
        length_error,
    }
}

/// Build the target `RegistryValue` for user `Path` preserving the baseline registry type
/// (`REG_EXPAND_SZ` or `REG_SZ`; defaults to `REG_SZ` if originally missing).
pub fn compose_user_path_registry_value(
    baseline: &BaselineValue,
    composed_path: &str,
) -> RegistryValue {
    match baseline {
        BaselineValue::Present(orig) => {
            let reg_type = if orig.reg_type.is_supported() {
                orig.reg_type
            } else {
                RegType::Sz
            };
            RegistryValue::new_with_type(orig.name.clone(), reg_type, composed_path)
        }
        BaselineValue::Missing => RegistryValue::new_sz("Path", composed_path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_rejects_unsafe_paths() {
        assert!(validate_path_syntax("C:tools").is_err());
        assert!(validate_path_syntax(".").is_err());
        assert!(validate_path_syntax(r"C:\").is_err());
        assert!(validate_path_syntax(r"\\server\share\bin").is_err());
        assert!(validate_path_syntax(r"\\?\C:\Tools\bin").is_err());
        assert!(validate_path_syntax(r"D:\Tools\a;b").is_err());
        assert!(validate_path_syntax(r"D:\Tools\%JAVA_HOME%\bin").is_err());
        assert!(validate_path_syntax(r#"D:\Tools\"bin""#).is_err());
        assert!(validate_path_syntax(r"D:\Tools\..\bin").is_err());

        assert!(validate_path_syntax(r"D:\Tools\jdk-21\bin").is_ok());
        assert!(validate_path_syntax(r"D:\开发工具\node 20\bin").is_ok());
    }

    struct MockInspector {
        dirs: BTreeMap<String, Result<InspectedDir, DirInspectError>>,
        cmds: BTreeMap<(String, String), String>,
    }

    impl PathInspector for MockInspector {
        fn inspect_dir(&self, path: &str) -> Result<InspectedDir, DirInspectError> {
            self.dirs
                .get(path)
                .cloned()
                .unwrap_or(Err(DirInspectError::NotFound))
        }

        fn resolve_existing_identity(&self, entry: &str) -> Option<(String, String)> {
            if entry.contains('%') {
                return None;
            }
            self.dirs
                .get(entry)
                .and_then(|r| r.as_ref().ok())
                .map(|d| (d.canonical_path.clone(), d.identity.clone()))
        }

        fn find_command_in_dir(&self, dir: &str, cmd: &str) -> Option<String> {
            self.cmds
                .get(&(dir.to_string(), cmd.to_string()))
                .cloned()
        }
    }

    #[test]
    fn preserves_empty_entries_and_expand_sz_and_detects_duplicates() {
        let mut dirs = BTreeMap::new();
        let ok_dir = |p: &str| {
            Ok(InspectedDir {
                canonical_path: p.to_string(),
                identity: p.to_ascii_lowercase(),
                drive_kind: DriveKind::Fixed,
                has_reparse_point_in_chain: false,
                writable_by_broad_users: false,
                ancestor_replaceable_by_broad_users: false,
                permission_check_reliable: true,
            })
        };
        dirs.insert(r"C:\Windows\System32".into(), ok_dir(r"C:\Windows\System32"));
        dirs.insert(r"C:\Users\demo\bin".into(), ok_dir(r"C:\Users\demo\bin"));
        dirs.insert(r"D:\Tools\jdk-21\bin".into(), ok_dir(r"D:\Tools\jdk-21\bin"));

        let mut cmds = BTreeMap::new();
        cmds.insert(
            (r"D:\Tools\jdk-21\bin".into(), "java".into()),
            r"D:\Tools\jdk-21\bin\java.exe".into(),
        );
        cmds.insert(
            (r"C:\Users\demo\bin".into(), "java".into()),
            r"C:\Users\demo\bin\java.exe".into(),
        );

        let inspector = MockInspector { dirs, cmds };
        let user_base = BaselineValue::Present(RegistryValue::new_with_type(
            "Path",
            RegType::ExpandSz,
            r"C:\Users\demo\bin;;%APPDATA%\npm",
        ));

        let preview = evaluate_path_preview(
            &[
                r"D:\Tools\jdk-21\bin".to_string(),
                r"C:\Users\demo\bin".to_string(),
            ],
            Some(r"C:\Windows\System32"),
            &user_base,
            &inspector,
        );

        assert!(!preview.has_blocking_errors);
        assert_eq!(preview.effective_prepend, vec![r"D:\Tools\jdk-21\bin"]);
        assert_eq!(
            preview.composed_user_path.as_deref(),
            Some(r"D:\Tools\jdk-21\bin;C:\Users\demo\bin;;%APPDATA%\npm")
        );
        let reg_val = compose_user_path_registry_value(
            &user_base,
            preview.composed_user_path.as_deref().unwrap(),
        );
        assert_eq!(reg_val.reg_type, RegType::ExpandSz);

        let java_hit = preview
            .command_hits
            .iter()
            .find(|c| c.command == "java")
            .unwrap();
        assert!(java_hit.changed);
        assert_eq!(
            java_hit.before_hit.as_deref(),
            Some(r"C:\Users\demo\bin\java.exe")
        );
        assert_eq!(
            java_hit.after_hit.as_deref(),
            Some(r"D:\Tools\jdk-21\bin\java.exe")
        );
    }
}
