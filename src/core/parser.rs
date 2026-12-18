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

enum RawLineKind {
    Blank,
    Comment,
    Unset { key: String },
    Path { entries: Vec<String> },
    Set { key: String, value: String },
}

fn is_wrapped_in_matching_quotes(s: &str) -> bool {
    s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\'')))
}

fn unquote_value(t: &str) -> (bool, String) {
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        (true, inner.replace("\\\"", "\""))
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        let inner = &t[1..t.len() - 1];
        (true, inner.to_string())
    } else {
        (false, t.to_string())
    }
}

fn strip_unset_prefix(trimmed: &str) -> Option<&str> {
    if trimmed.len() > 5 && trimmed[..5].eq_ignore_ascii_case("unset") {
        let next = trimmed.as_bytes()[5];
        if next == b' ' || next == b'\t' {
            return Some(trimmed[5..].trim_start_matches([' ', '\t']));
        }
    }
    None
}

fn strip_assignment_prefix(s: &str) -> &str {
    if s.len() >= 5 && s[..5].eq_ignore_ascii_case("$env:") {
        return s[5..].trim_start_matches([' ', '\t']);
    }
    for kw in ["export", "set"] {
        if s.len() > kw.len() && s[..kw.len()].eq_ignore_ascii_case(kw) {
            let next = s.as_bytes()[kw.len()];
            if next == b' ' || next == b'\t' {
                let rest = s[kw.len()..].trim_start_matches([' ', '\t']);
                if !rest.is_empty() && !rest.starts_with('=') && !rest.starts_with(':') {
                    return rest;
                }
            }
        }
    }
    s
}

fn parse_single_line(
    raw_line: &str,
    line_no: usize,
    allow_path: bool,
) -> Result<RawLineKind, ParseError> {
    let trimmed_ws = raw_line.trim();
    if trimmed_ws.is_empty() {
        return Ok(RawLineKind::Blank);
    }
    if trimmed_ws.starts_with('#') {
        return Ok(RawLineKind::Comment);
    }

    let line = raw_line.trim_matches([' ', '\t', '\r']);

    if let Some(rest) = strip_unset_prefix(line) {
        let key = rest.trim();
        if key.contains(char::is_whitespace) {
            return Err(ParseError {
                line: line_no,
                kind: ParseErrorKind::InvalidSyntax,
                message: tr(
                    "unset 语句只能指定一个变量名",
                    "unset expects a single variable name",
                )
                .to_string(),
            });
        }
        if allow_path && is_path_key(key) {
            return Err(ParseError {
                line: line_no,
                kind: ParseErrorKind::ReservedPathKey,
                message: tr(
                    "不能移除整个用户 Path。如需清除前置目录，请删除或注释 PATH 行",
                    "Cannot unset the entire user Path. Remove or comment out the PATH line instead",
                )
                .to_string(),
            });
        }
        validate_var_key(key).map_err(|(kind, message)| ParseError {
            line: line_no,
            kind,
            message,
        })?;
        return Ok(RawLineKind::Unset {
            key: key.to_string(),
        });
    }

    let stmt = strip_assignment_prefix(line);
    let Some(sep_idx) = stmt.find(['=', ':', ' ', '\t']) else {
        return Err(ParseError {
            line: line_no,
            kind: ParseErrorKind::InvalidSyntax,
            message: tr(
                "格式应为 `KEY=VALUE` 或 `unset KEY`",
                "Expected `KEY=VALUE` or `unset KEY`",
            )
            .to_string(),
        });
    };

    let key = stmt[..sep_idx].trim();
    let after_key = stmt[sep_idx..].trim_start_matches([' ', '\t']);
    let raw_val_part = if after_key.starts_with('=') || after_key.starts_with(':') {
        &after_key[1..]
    } else {
        after_key
    };

    let t = raw_val_part.trim_matches([' ', '\t', '\r']);
    let (was_quoted, val) = unquote_value(t);

    if allow_path && is_path_key(key) {
        if t.contains('\0') {
            return Err(ParseError {
                line: line_no,
                kind: ParseErrorKind::EmptyValueUseUnset,
                message: tr(
                    "PATH 值不能为空或包含 NUL。如需清除前置目录，请删除或注释该行",
                    "PATH value cannot be empty or contain NUL. Remove or comment out this line instead",
                )
                .to_string(),
            });
        }
        let entries: Vec<String> = val
            .split(';')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        if entries.is_empty() {
            return Err(ParseError {
                line: line_no,
                kind: ParseErrorKind::EmptyValueUseUnset,
                message: tr(
                    "PATH 值不能为空。如需清除前置目录，请删除或注释该行",
                    "PATH value cannot be empty. Remove or comment out this line instead",
                )
                .to_string(),
            });
        }
        return Ok(RawLineKind::Path { entries });
    }

    validate_var_key(key).map_err(|(kind, message)| ParseError {
        line: line_no,
        kind,
        message,
    })?;

    if t.contains('\0') {
        let message = if is_en() {
            format!(
                "Value for \"{}\" cannot contain NUL; use `{}=` or `unset {}` to remove user value",
                key, key, key
            )
        } else {
            format!(
                "变量 \"{}\" 的值不能包含 NUL；如需移除用户值，请使用 `{}=` 或 `unset {}`",
                key, key, key
            )
        };
        return Err(ParseError {
            line: line_no,
            kind: ParseErrorKind::EmptyValueUseUnset,
            message,
        });
    }

    if val.is_empty() {
        if was_quoted {
            let message = if is_en() {
                format!(
                    "Value for \"{}\" cannot be empty quotes; use `{}=` or `unset {}` to remove user value",
                    key, key, key
                )
            } else {
                format!(
                    "变量 \"{}\" 的值不能为空引号；如需移除用户值，请使用 `{}=` 或 `unset {}`",
                    key, key, key
                )
            };
            return Err(ParseError {
                line: line_no,
                kind: ParseErrorKind::EmptyValueUseUnset,
                message,
            });
        }
        return Ok(RawLineKind::Unset {
            key: key.to_string(),
        });
    }

    Ok(RawLineKind::Set {
        key: key.to_string(),
        value: val,
    })
}

/// Parse profile text matching prototype semantics:
/// - `KEY=VALUE` (plus relaxed separators, quotes, and shell prefixes) sets variable
/// - `unset KEY` or unquoted empty `KEY=` removes user value, `#` comments skipped
/// - `PATH=dir1;dir2` is parsed into `path_entries` (user Path prepend directories)
/// - `unset PATH` and empty `PATH=` are rejected
/// - Duplicate keys are ASCII case-insensitive; last active line wins
pub fn parse_profile_text_with_path(text: &str) -> Result<ParsedProfileText, Vec<ParseError>> {
    let mut errors = Vec::new();
    let mut active: BTreeMap<String, (usize, VarAction)> = BTreeMap::new();
    let mut path_entries: Vec<String> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        match parse_single_line(raw_line, line_no, true) {
            Ok(RawLineKind::Blank | RawLineKind::Comment) => {}
            Ok(RawLineKind::Unset { key }) => {
                let norm = normalize_key(&key);
                active.insert(norm, (idx, VarAction::Unset { key }));
            }
            Ok(RawLineKind::Path { entries }) => {
                path_entries = entries;
            }
            Ok(RawLineKind::Set { key, value }) => {
                let norm = normalize_key(&key);
                active.insert(norm, (idx, VarAction::Set { key, value }));
            }
            Err(err) => errors.push(err),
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
        if let Some((k, is_unset)) = extract_line_key_info(line) {
            if !is_unset && is_path_key(&k) {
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
    let mut active: BTreeMap<String, (usize, VarAction)> = BTreeMap::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        match parse_single_line(raw_line, line_no, false) {
            Ok(RawLineKind::Blank | RawLineKind::Comment) => {}
            Ok(RawLineKind::Unset { key }) => {
                let norm = normalize_key(&key);
                active.insert(norm, (idx, VarAction::Unset { key }));
            }
            Ok(RawLineKind::Set { key, value }) => {
                let norm = normalize_key(&key);
                active.insert(norm, (idx, VarAction::Set { key, value }));
            }
            Ok(RawLineKind::Path { .. }) => unreachable!("allow_path is false"),
            Err(err) => errors.push(err),
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut ordered: Vec<(usize, VarAction)> = active.into_values().collect();
    ordered.sort_by_key(|(idx, _)| *idx);
    Ok(ordered.into_iter().map(|(_, action)| action).collect())
}

/// Format a single `VarAction` as a text line.
pub fn format_action_line(action: &VarAction) -> String {
    match action {
        VarAction::Set { key, value } => {
            let needs_quotes = value != value.trim_matches([' ', '\t', '\r'])
                || is_wrapped_in_matching_quotes(value);
            if needs_quotes {
                let escaped = value.replace('"', "\\\"");
                format!("{}=\"{}\"", key, escaped)
            } else {
                format!("{}={}", key, value)
            }
        }
        VarAction::Unset { key } => format!("unset {}", key),
    }
}

/// Normalize profile text line-by-line into canonical `KEY=VALUE` / `unset KEY` / `PATH=dir1;dir2`,
/// preserving blank lines, `#` comments, and any invalid lines (without losing user input).
pub fn format_profile_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    text.lines()
        .enumerate()
        .map(|(idx, raw_line)| match parse_single_line(raw_line, idx + 1, true) {
            Ok(RawLineKind::Blank) => String::new(),
            Ok(RawLineKind::Comment) => raw_line.trim_end().to_string(),
            Ok(RawLineKind::Unset { key }) => format_action_line(&VarAction::Unset { key }),
            Ok(RawLineKind::Path { entries }) => format!("PATH={}", entries.join(";")),
            Ok(RawLineKind::Set { key, value }) => {
                format_action_line(&VarAction::Set { key, value })
            }
            Err(_) => raw_line.trim_end().to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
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

/// Extract `(key, is_unset)` from a single line if it is a recognizable unset or assignment line.
fn extract_line_key_info(raw_line: &str) -> Option<(String, bool)> {
    let trimmed_ws = raw_line.trim();
    if trimmed_ws.is_empty() || trimmed_ws.starts_with('#') {
        return None;
    }
    let line = raw_line.trim_matches([' ', '\t', '\r']);
    if let Some(rest) = strip_unset_prefix(line) {
        let k = rest.trim();
        if !k.is_empty() && !k.contains(char::is_whitespace) {
            return Some((k.to_string(), true));
        }
        return None;
    }
    let stmt = strip_assignment_prefix(line);
    let sep_idx = stmt.find(['=', ':', ' ', '\t'])?;
    let k = stmt[..sep_idx].trim();
    if is_path_key(k) || validate_var_key(k).is_ok() {
        Some((k.to_string(), false))
    } else {
        None
    }
}

/// Extract active key from a single line if it is not blank or a comment.
fn line_active_key(raw_line: &str) -> Option<String> {
    extract_line_key_info(raw_line).map(|(k, _)| k)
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
    fn rejects_path_in_strict_mode_and_empty_quotes_or_empty_path() {
        let errs = parse_profile_text("Path=C:\\bin\nFOO=\"\"\nBAR=''\n").unwrap_err();
        assert_eq!(errs.len(), 3);
        assert_eq!(errs[0].kind, ParseErrorKind::ReservedPathKey);
        assert_eq!(errs[1].kind, ParseErrorKind::EmptyValueUseUnset);
        assert_eq!(errs[2].kind, ParseErrorKind::EmptyValueUseUnset);

        let errs_with_path =
            parse_profile_text_with_path("PATH=\nPATH = \" ; \"\nunset PATH\nFOO = \"\"\n")
                .unwrap_err();
        assert_eq!(errs_with_path.len(), 4);
        assert_eq!(errs_with_path[0].kind, ParseErrorKind::EmptyValueUseUnset);
        assert_eq!(errs_with_path[1].kind, ParseErrorKind::EmptyValueUseUnset);
        assert_eq!(errs_with_path[2].kind, ParseErrorKind::ReservedPathKey);
        assert_eq!(errs_with_path[3].kind, ParseErrorKind::EmptyValueUseUnset);
    }

    #[test]
    fn supports_unset_and_equals_in_value() {
        let text = "API_URL=https://api.example.com?a=1&b=2\nunset   \t HTTPS_PROXY\n";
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
    fn relaxed_separators_urls_and_windows_paths() {
        let text = "\
fdsf = 111
APP_PORT 3000
TAB_KEY\t42
API_URL: http://127.0.0.1:8080?a=1&b=2
WS_ENDPOINT ws://127.0.0.1:9000/live?token=abc=
JAVA_HOME = D:\\Tools\\jdk-21
PATH D:\\Tools\\bin;C:\\bin
";
        let parsed = parse_profile_text_with_path(text).unwrap();
        assert_eq!(
            parsed.actions,
            vec![
                VarAction::Set {
                    key: "fdsf".into(),
                    value: "111".into(),
                },
                VarAction::Set {
                    key: "APP_PORT".into(),
                    value: "3000".into(),
                },
                VarAction::Set {
                    key: "TAB_KEY".into(),
                    value: "42".into(),
                },
                VarAction::Set {
                    key: "API_URL".into(),
                    value: "http://127.0.0.1:8080?a=1&b=2".into(),
                },
                VarAction::Set {
                    key: "WS_ENDPOINT".into(),
                    value: "ws://127.0.0.1:9000/live?token=abc=".into(),
                },
                VarAction::Set {
                    key: "JAVA_HOME".into(),
                    value: r"D:\Tools\jdk-21".into(),
                },
            ]
        );
        assert_eq!(
            parsed.path_entries,
            vec![r"D:\Tools\bin".to_string(), r"C:\bin".to_string()]
        );

        let parsed_path2 = parse_profile_text_with_path(r#"PATH = "D:\a ; C:\b""#).unwrap();
        assert_eq!(
            parsed_path2.path_entries,
            vec![r"D:\a".to_string(), r"C:\b".to_string()]
        );
    }

    #[test]
    fn prefix_stripping_and_keyword_variable_name_boundaries() {
        let text = "\
export FOO = \"bar\"
EXPORT BAR 123
set BAZ=qux
SET   QUUX : 456
$env:CACHE = \"D:\\Tools\\new\\bin\"
$ENV:PORT = 8080
set = 1
export: 2
export : 3
set_var = 4
";
        let parsed = parse_profile_text_with_path(text).unwrap();
        assert_eq!(
            parsed.actions,
            vec![
                VarAction::Set {
                    key: "FOO".into(),
                    value: "bar".into(),
                },
                VarAction::Set {
                    key: "BAR".into(),
                    value: "123".into(),
                },
                VarAction::Set {
                    key: "BAZ".into(),
                    value: "qux".into(),
                },
                VarAction::Set {
                    key: "QUUX".into(),
                    value: "456".into(),
                },
                VarAction::Set {
                    key: "CACHE".into(),
                    value: r"D:\Tools\new\bin".into(),
                },
                VarAction::Set {
                    key: "PORT".into(),
                    value: "8080".into(),
                },
                VarAction::Set {
                    key: "set".into(),
                    value: "1".into(),
                },
                VarAction::Set {
                    key: "export".into(),
                    value: "3".into(),
                },
                VarAction::Set {
                    key: "set_var".into(),
                    value: "4".into(),
                },
            ]
        );
    }

    #[test]
    fn unquoted_empty_value_converts_to_unset() {
        let text = "\
A=
B =   
C:
D :  
export E=
set F = 
$env:G =
";
        let parsed_strict = parse_profile_text(text).unwrap();
        let parsed_with_path = parse_profile_text_with_path(text).unwrap();
        let expected: Vec<VarAction> = ["A", "B", "C", "D", "E", "F", "G"]
            .into_iter()
            .map(|k| VarAction::Unset { key: k.into() })
            .collect();
        assert_eq!(parsed_strict, expected);
        assert_eq!(parsed_with_path.actions, expected);

        let formatted = format_profile_text(text);
        assert_eq!(
            formatted,
            "unset A\nunset B\nunset C\nunset D\nunset E\nunset F\nunset G"
        );
    }

    #[test]
    fn quoting_whitespace_and_roundtrip_idempotence() {
        let text = "\
PAD = \"  hello  \"
SINGLE = '  D:\\Tools\\new\\bin  '
ESCAPED = \"say \\\"hi\\\" now\"
WRAPPED_DQ = '\"quoted\"'
WRAPPED_SQ = \"'single'\"
fdsf = 111
";
        let p1 = parse_profile_text_with_path(text).unwrap();
        assert_eq!(
            p1.actions[0],
            VarAction::Set {
                key: "PAD".into(),
                value: "  hello  ".into()
            }
        );
        assert_eq!(
            p1.actions[1],
            VarAction::Set {
                key: "SINGLE".into(),
                value: r"  D:\Tools\new\bin  ".into()
            }
        );
        assert_eq!(
            p1.actions[2],
            VarAction::Set {
                key: "ESCAPED".into(),
                value: "say \"hi\" now".into()
            }
        );
        assert_eq!(
            p1.actions[3],
            VarAction::Set {
                key: "WRAPPED_DQ".into(),
                value: "\"quoted\"".into()
            }
        );
        assert_eq!(
            p1.actions[4],
            VarAction::Set {
                key: "WRAPPED_SQ".into(),
                value: "'single'".into()
            }
        );

        let f1 = format_profile_text(text);
        assert_eq!(
            f1,
            "PAD=\"  hello  \"\n\
             SINGLE=\"  D:\\Tools\\new\\bin  \"\n\
             ESCAPED=say \"hi\" now\n\
             WRAPPED_DQ=\"\\\"quoted\\\"\"\n\
             WRAPPED_SQ=\"'single'\"\n\
             fdsf=111"
        );

        // Round-trip & idempotence: parse(format(x)) == parse(x) and format(format(x)) == format(x)
        let p2 = parse_profile_text_with_path(&f1).unwrap();
        assert_eq!(p1, p2);
        let f2 = format_profile_text(&f1);
        assert_eq!(f1, f2);
    }

    #[test]
    fn format_profile_text_preserves_comments_blanks_and_invalid_lines() {
        let input = "\
# 顶部注释   
   
fdsf = 111
  # 缩进注释  
export FOO = 
PATH = D:\\a ; C:\\b  
INVALID_NO_SEP   
BAR = \"\"  
";
        let formatted = format_profile_text(input);
        assert_eq!(
            formatted,
            "\
# 顶部注释

fdsf=111
  # 缩进注释
unset FOO
PATH=D:\\a;C:\\b
INVALID_NO_SEP
BAR = \"\""
        );
    }

    #[test]
    fn upsert_remove_and_sync_path_support_relaxed_syntax() {
        let src = "# comment\nexport FOO 1\n$env:Path = \"D:\\old1 ; D:\\old2\"\nset = 10";

        let upserted = upsert_action_in_text(
            src,
            None,
            &VarAction::Set {
                key: "foo".into(),
                value: "2".into(),
            },
        );
        assert_eq!(
            upserted,
            "# comment\nfoo=2\n$env:Path = \"D:\\old1 ; D:\\old2\"\nset = 10"
        );

        let synced = sync_path_into_text(&upserted, &[r"C:\new".into()]);
        assert_eq!(synced, "# comment\nfoo=2\nPATH=C:\\new\nset = 10");

        let cleared_path = sync_path_into_text(&synced, &[]);
        assert_eq!(cleared_path, "# comment\nfoo=2\nset = 10");

        let removed_set = remove_key_from_text(&cleared_path, "SET");
        assert_eq!(removed_set, "# comment\nfoo=2");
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
