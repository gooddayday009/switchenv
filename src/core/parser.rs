use crate::core::model::{is_path_key, normalize_key, VarAction};
use crate::i18n::{is_en, tr};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseErrorKind {
    InvalidKey,
    ReservedPathKey,
    EmptyValueUseUnset,
    InvalidSyntax,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub kind: ParseErrorKind,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if is_en() {
            write!(f, "Line {}: {}", self.line, self.message)
        } else {
            write!(f, "第 {} 行：{}", self.line, self.message)
        }
    }
}

impl std::error::Error for ParseError {}

/// Validate a variable name: `[A-Za-z_][A-Za-z0-9_]*`, rejecting `Path` (case-insensitive).
pub fn validate_var_key(key: &str) -> Result<(), (ParseErrorKind, String)> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err((
            ParseErrorKind::InvalidKey,
            tr("变量名不能为空", "Variable name cannot be empty").to_string(),
        ));
    }
    if is_path_key(trimmed) {
        return Err((
            ParseErrorKind::ReservedPathKey,
            tr(
                "Path 请通过专用「编辑 Path」入口管理",
                "Manage Path via the dedicated \"Edit Path\" editor",
            )
            .to_string(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        let msg = if is_en() {
            format!(
                "Invalid variable name \"{}\"; must match [A-Za-z_][A-Za-z0-9_]*",
                trimmed
            )
        } else {
            format!(
                "变量名 \"{}\" 不合法，须匹配 [A-Za-z_][A-Za-z0-9_]*",
                trimmed
            )
        };
        return Err((ParseErrorKind::InvalidKey, msg));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProfileText {
    pub actions: Vec<VarAction>,
    pub path_entries: Vec<String>,
}

/// Parse profile text matching prototype semantics:
/// - `KEY=VALUE` sets variable, `unset KEY` removes user value, `#` comments skipped
/// - `PATH=dir1;dir2` is parsed into `path_entries` (user Path prepend directories)
/// - `unset PATH` is rejected
/// - Duplicate keys are ASCII case-insensitive; last active line wins
pub fn parse_profile_text_with_path(text: &str) -> Result<ParsedProfileText, Vec<ParseError>> {
    let mut errors = Vec::new();
    let mut active: BTreeMap<String, (usize, VarAction)> = BTreeMap::new();
    let mut path_entries: Vec<String> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(rest) = strip_unset_prefix(trimmed) {
            let key = rest.trim();
            if key.contains(char::is_whitespace) {
                errors.push(ParseError {
                    line: line_no,
                    kind: ParseErrorKind::InvalidSyntax,
                    message: tr(
                        "unset 语句只能指定一个变量名",
                        "unset expects a single variable name",
                    )
                    .to_string(),
                });
                continue;
            }
            if is_path_key(key) {
                errors.push(ParseError {
                    line: line_no,
                    kind: ParseErrorKind::ReservedPathKey,
                    message: tr(
                        "不能移除整个用户 Path。如需清除前置目录，请删除或注释 PATH 行",
                        "Cannot unset the entire user Path. Remove or comment out the PATH line instead",
                    )
                    .to_string(),
                });
                continue;
            }
            match validate_var_key(key) {
                Ok(()) => {
                    let norm = normalize_key(key);
                    active.insert(
                        norm,
                        (
                            idx,
                            VarAction::Unset {
                                key: key.to_string(),
                            },
                        ),
                    );
                }
                Err((kind, message)) => errors.push(ParseError {
                    line: line_no,
                    kind,
                    message,
                }),
            }
            continue;
        }

        if let Some((raw_key, raw_val)) = raw_line.split_once('=') {
            let key = raw_key.trim();
            if is_path_key(key) {
                if raw_val.trim().is_empty() {
                    errors.push(ParseError {
                        line: line_no,
                        kind: ParseErrorKind::EmptyValueUseUnset,
                        message: tr(
                            "PATH 值不能为空。如需清除前置目录，请删除或注释该行",
                            "PATH value cannot be empty. Remove or comment out this line instead",
                        )
                        .to_string(),
                    });
                    continue;
                }
                path_entries = raw_val
                    .split(';')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
                continue;
            }
            if let Err((kind, message)) = validate_var_key(key) {
                errors.push(ParseError {
                    line: line_no,
                    kind,
                    message,
                });
                continue;
            }
            if raw_val.is_empty() || raw_val.contains('\0') {
                let message = if is_en() {
                    format!(
                        "Value for \"{}\" cannot be empty or contain NUL; use `unset {}` to remove user value",
                        key, key
                    )
                } else {
                    format!(
                        "变量 \"{}\" 的值不能为空或包含 NUL；如需移除用户值，请使用 `unset {}`",
                        key, key
                    )
                };
                errors.push(ParseError {
                    line: line_no,
                    kind: ParseErrorKind::EmptyValueUseUnset,
                    message,
                });
                continue;
            }
            let norm = normalize_key(key);
            active.insert(
                norm,
                (
                    idx,
                    VarAction::Set {
                        key: key.to_string(),
                        value: raw_val.to_string(),
                    },
                ),
            );
        } else {
            errors.push(ParseError {
                line: line_no,
                kind: ParseErrorKind::InvalidSyntax,
                message: tr(
                    "格式应为 `KEY=VALUE` 或 `unset KEY`",
                    "Expected `KEY=VALUE` or `unset KEY`",
                )
                .to_string(),
            });
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut ordered: Vec<(usize, VarAction)> = active.into_values().collect();
    ordered.sort_by_key(|(idx, _)| *idx);
    Ok(ParsedProfileText {
        actions: ordered.into_iter().map(|(_, action)| action).collect(),
        path_entries,
    })
}

/// Sync `path_entries` back into `raw_text` as `PATH=dir1;dir2`, matching prototype `syncPathIntoText`.
pub fn sync_path_into_text(text: &str, entries: &[String]) -> String {
    let mut lines: Vec<String> = if text.is_empty() {
        Vec::new()
    } else {
        text.lines().map(|l| l.to_string()).collect()
    };

    let mut path_indices = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((raw_key, _)) = trimmed.split_once('=') {
            if is_path_key(raw_key) {
                path_indices.push(idx);
            }
        }
    }

    if !entries.is_empty() {
        let new_line = format!("PATH={}", entries.join(";"));
        if let Some(&last_idx) = path_indices.last() {
            lines[last_idx] = new_line;
        } else {
            lines.push(new_line);
        }
        lines.join("\n")
    } else {
        lines
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| !path_indices.contains(idx))
            .map(|(_, l)| l)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Parse profile text into ordered effective `VarAction`s (rejecting direct `Path` in strict mode).
pub fn parse_profile_text(text: &str) -> Result<Vec<VarAction>, Vec<ParseError>> {
    let mut errors = Vec::new();
    // Map normalized_key -> (order_index, VarAction)
    let mut active: BTreeMap<String, (usize, VarAction)> = BTreeMap::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Check `unset KEY` (case-insensitive `unset` followed by whitespace)
        if let Some(rest) = strip_unset_prefix(trimmed) {
            let key = rest.trim();
            if key.contains(char::is_whitespace) {
                errors.push(ParseError {
                    line: line_no,
                    kind: ParseErrorKind::InvalidSyntax,
                    message: "unset 语句只能指定一个变量名".to_string(),
                });
                continue;
            }
            match validate_var_key(key) {
                Ok(()) => {
                    let norm = normalize_key(key);
                    active.insert(
                        norm,
                        (
                            idx,
                            VarAction::Unset {
                                key: key.to_string(),
                            },
                        ),
                    );
                }
                Err((kind, message)) => errors.push(ParseError {
                    line: line_no,
                    kind,
                    message,
                }),
            }
            continue;
        }

        // Otherwise must be `KEY=VALUE` split on first `=`
        if let Some((raw_key, raw_val)) = raw_line.split_once('=') {
            let key = raw_key.trim();
            if let Err((kind, message)) = validate_var_key(key) {
                errors.push(ParseError {
                    line: line_no,
                    kind,
                    message,
                });
                continue;
            }
            if raw_val.is_empty() {
                errors.push(ParseError {
                    line: line_no,
                    kind: ParseErrorKind::EmptyValueUseUnset,
                    message: format!(
                        "变量 \"{}\" 的值为空；如需移除用户值，请使用 `unset {}`",
                        key, key
                    ),
                });
                continue;
            }
            let norm = normalize_key(key);
            active.insert(
                norm,
                (
                    idx,
                    VarAction::Set {
                        key: key.to_string(),
                        value: raw_val.to_string(),
                    },
                ),
            );
        } else {
            errors.push(ParseError {
                line: line_no,
                kind: ParseErrorKind::InvalidSyntax,
                message: "格式应为 `KEY=VALUE` 或 `unset KEY`".to_string(),
            });
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut ordered: Vec<(usize, VarAction)> = active.into_values().collect();
    ordered.sort_by_key(|(idx, _)| *idx);
    Ok(ordered.into_iter().map(|(_, action)| action).collect())
}

fn strip_unset_prefix(trimmed: &str) -> Option<&str> {
    if trimmed.len() >= 6 && trimmed[..5].eq_ignore_ascii_case("unset") {
        let next = trimmed.as_bytes()[5];
        if next == b' ' || next == b'\t' {
            return Some(&trimmed[6..]);
        }
    }
    None
}

/// Format a single `VarAction` as a text line.
pub fn format_action_line(action: &VarAction) -> String {
    match action {
        VarAction::Set { key, value } => format!("{}={}", key, value),
        VarAction::Unset { key } => format!("unset {}", key),
    }
}

/// Upsert a variable action into `raw_text`, preserving existing comments and blank lines.
/// If `original_key` is provided (e.g. renaming a variable in table mode), removes all active
/// lines matching `original_key` as well as `action.key()`, replacing the last matching line
/// in-place or appending at the end.
pub fn upsert_action_in_text(
    raw_text: &str,
    original_key: Option<&str>,
    action: &VarAction,
) -> String {
    let target_norm = action.normalized_key();
    let orig_norm = original_key.map(normalize_key);
    let formatted = format_action_line(action);

    let mut lines: Vec<String> = if raw_text.is_empty() {
        Vec::new()
    } else {
        raw_text.lines().map(|l| l.to_string()).collect()
    };

    let mut last_match_idx: Option<usize> = None;
    let mut match_indices = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some(k) = line_active_key(line) {
            let kn = normalize_key(&k);
            if kn == target_norm || orig_norm.as_deref() == Some(kn.as_str()) {
                last_match_idx = Some(i);
                match_indices.push(i);
            }
        }
    }

    if let Some(last_idx) = last_match_idx {
        lines[last_idx] = formatted;
        // Remove earlier duplicate active definitions of the same key so table & text stay clean
        for &idx in match_indices.iter().rev() {
            if idx != last_idx {
                lines.remove(idx);
            }
        }
    } else {
        lines.push(formatted);
    }

    lines.join("\n")
}

/// Remove all active definitions of `key` (case-insensitive) from `raw_text`, preserving comments.
pub fn remove_key_from_text(raw_text: &str, key: &str) -> String {
    let target_norm = normalize_key(key);
    let lines: Vec<&str> = raw_text
        .lines()
        .filter(|line| {
            if let Some(k) = line_active_key(line) {
                normalize_key(&k) != target_norm
            } else {
                true
            }
        })
        .collect();
    lines.join("\n")
}

/// Extract active key from a single line if it is not blank or a comment.
fn line_active_key(raw_line: &str) -> Option<String> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some(rest) = strip_unset_prefix(trimmed) {
        let k = rest.trim();
        if !k.is_empty() {
            return Some(k.to_string());
        }
    }
    if let Some((raw_key, _)) = raw_line.split_once('=') {
        let k = raw_key.trim();
        if !k.is_empty() {
            return Some(k.to_string());
        }
    }
    None
}

/// Toggle `# ` comments on lines in `start_line..=end_line` (0-indexed).
/// If all non-empty lines in range are commented, uncomments them; otherwise comments them.
pub fn toggle_comment_lines(text: &str, start_line: usize, end_line: usize) -> String {
    let mut lines: Vec<String> = if text.is_empty() {
        vec![String::new()]
    } else {
        text.lines().map(|l| l.to_string()).collect()
    };
    if lines.is_empty() {
        return String::new();
    }
    let start = start_line.min(lines.len() - 1);
    let end = end_line.min(lines.len() - 1).max(start);

    let non_empty: Vec<usize> = (start..=end)
        .filter(|&i| !lines[i].trim().is_empty())
        .collect();
    if non_empty.is_empty() {
        return lines.join("\n");
    }

    let all_commented = non_empty
        .iter()
        .all(|&i| lines[i].trim_start().starts_with('#'));

    for i in non_empty {
        if all_commented {
            let trimmed_start = lines[i].trim_start();
            let leading_ws = &lines[i][..lines[i].len() - trimmed_start.len()];
            let after_hash = trimmed_start
                .strip_prefix("# ")
                .or_else(|| trimmed_start.strip_prefix('#'))
                .unwrap_or(trimmed_start);
            lines[i] = format!("{}{}", leading_ws, after_hash);
        } else {
            lines[i] = format!("# {}", lines[i]);
        }
    }

    lines.join("\n")
}

/// Serialize a list of `VarAction`s to canonical text.
pub fn serialize_actions(actions: &[VarAction]) -> String {
    actions
        .iter()
        .map(format_action_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Parse Path editor text (one directory per line, `#` comments and blank lines skipped).
pub fn parse_path_text(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_active_line_wins_case_insensitive() {
        let text = "# comment\nAPP_MODE=local\napp_mode=test\n";
        let actions = parse_profile_text(text).unwrap();
        assert_eq!(
            actions,
            vec![VarAction::Set {
                key: "app_mode".to_string(),
                value: "test".to_string()
            }]
        );

        let commented = toggle_comment_lines(text, 2, 2);
        let actions2 = parse_profile_text(&commented).unwrap();
        assert_eq!(
            actions2,
            vec![VarAction::Set {
                key: "APP_MODE".to_string(),
                value: "local".to_string()
            }]
        );
    }

    #[test]
    fn rejects_path_and_empty_value() {
        let errs = parse_profile_text("Path=C:\\bin\nFOO=\n").unwrap_err();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].kind, ParseErrorKind::ReservedPathKey);
        assert_eq!(errs[1].kind, ParseErrorKind::EmptyValueUseUnset);
    }

    #[test]
    fn supports_unset_and_equals_in_value() {
        let text = "API_URL=https://api.example.com?a=1&b=2\nunset HTTPS_PROXY\n";
        let actions = parse_profile_text(text).unwrap();
        assert_eq!(actions.len(), 2);
        assert_eq!(
            actions[0],
            VarAction::Set {
                key: "API_URL".to_string(),
                value: "https://api.example.com?a=1&b=2".to_string()
            }
        );
        assert_eq!(
            actions[1],
            VarAction::Unset {
                key: "HTTPS_PROXY".to_string()
            }
        );
    }

    #[test]
    fn toggle_comments_roundtrip() {
        let src = "A=1\nB=2\nC=3";
        let c1 = toggle_comment_lines(src, 0, 1);
        assert_eq!(c1, "# A=1\n# B=2\nC=3");
        let c2 = toggle_comment_lines(&c1, 0, 1);
        assert_eq!(c2, "A=1\nB=2\nC=3");
    }
}
