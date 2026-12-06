use crate::core::model::VarAction;
use crate::core::parser::{format_action_line, parse_profile_text_with_path, validate_var_key};
use crate::i18n::{is_en, tr};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Env,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportVarItem {
    pub key: String,
    pub op: String, // "set" | "unset"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportBundle {
    pub format: String,
    pub profile_name: String,
    pub variables: Vec<ExportVarItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedImport {
    pub suggested_name: Option<String>,
    pub actions: Vec<VarAction>,
    pub path_entries: Vec<String>,
}

/// Serialize selected variables and optional Path entries into `.env` or `.json`.
pub fn serialize_export(
    profile_name: &str,
    actions: &[VarAction],
    path_entries: &[String],
    format: ExportFormat,
) -> Result<String, String> {
    match format {
        ExportFormat::Env => {
            let mut lines = Vec::new();
            lines.push(if is_en() {
                format!("# SwitchEnv Export ({})", profile_name)
            } else {
                format!("# SwitchEnv 导出配置（{}）", profile_name)
            });
            for act in actions {
                lines.push(format_action_line(act));
            }
            if !path_entries.is_empty() {
                lines.push(format!("PATH={}", path_entries.join(";")));
            }
            Ok(lines.join("\n") + "\n")
        }
        ExportFormat::Json => {
            let variables = actions
                .iter()
                .map(|act| match act {
                    VarAction::Set { key, value } => ExportVarItem {
                        key: key.clone(),
                        op: "set".to_string(),
                        value: Some(value.clone()),
                    },
                    VarAction::Unset { key } => ExportVarItem {
                        key: key.clone(),
                        op: "unset".to_string(),
                        value: None,
                    },
                })
                .collect();
            let bundle = ExportBundle {
                format: "switchenv-export-v1".to_string(),
                profile_name: profile_name.to_string(),
                variables,
                path_entries: path_entries.to_vec(),
            };
            serde_json::to_string_pretty(&bundle)
                .map_err(|e| format!("序列化 JSON 失败：{}", e))
        }
    }
}

/// Parse an imported `.env` or `.json` file into candidate actions + Path entries.
pub fn parse_import_content(content: &str, file_name_hint: Option<&str>) -> Result<ParsedImport, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(tr("导入文件为空", "Import file is empty").to_string());
    }

    let is_json = trimmed.starts_with('{')
        || file_name_hint.is_some_and(|n| n.to_ascii_lowercase().ends_with(".json"));

    if is_json {
        // 1. Try SwitchEnv structured ExportBundle format first
        if let Ok(bundle) = serde_json::from_str::<ExportBundle>(trimmed) {
            let mut actions = Vec::new();
            for item in bundle.variables {
                if let Err((_, msg)) = validate_var_key(&item.key) {
                    return Err(format!("JSON 中存在非法变量名 {}：{}", item.key, msg));
                }
                if item.op.eq_ignore_ascii_case("unset") {
                    actions.push(VarAction::Unset { key: item.key });
                } else {
                    let val = item.value.unwrap_or_default();
                    if val.is_empty() {
                        return Err(format!(
                            "变量 {} 值为空；如需移除用户值，请使用 op=\"unset\"",
                            item.key
                        ));
                    }
                    actions.push(VarAction::Set {
                        key: item.key,
                        value: val,
                    });
                }
            }
            return Ok(ParsedImport {
                suggested_name: (!bundle.profile_name.trim().is_empty())
                    .then_some(bundle.profile_name),
                actions,
                path_entries: bundle.path_entries,
            });
        }

        // 2. Fallback: flat JSON object `{ "KEY": "VALUE", "KEY2": null }`
        if let Ok(map) = serde_json::from_str::<BTreeMap<String, Option<String>>>(trimmed) {
            let mut actions = Vec::new();
            let mut path_entries = Vec::new();
            for (k, v) in map {
                if k.eq_ignore_ascii_case("PATH") {
                    if let Some(p) = v {
                        path_entries = p
                            .split(';')
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect();
                    }
                    continue;
                }
                if let Err((_, msg)) = validate_var_key(&k) {
                    return Err(format!("JSON 中存在非法变量名 {}：{}", k, msg));
                }
                match v {
                    Some(val) if !val.is_empty() => actions.push(VarAction::Set { key: k, value: val }),
                    Some(_) | None => actions.push(VarAction::Unset { key: k }),
                }
            }
            return Ok(ParsedImport {
                suggested_name: file_name_hint.map(strip_ext),
                actions,
                path_entries,
            });
        }

        return Err(tr("无法解析 JSON 文件格式", "Unable to parse JSON format").to_string());
    }

    // `.env` text format
    let parsed = parse_profile_text_with_path(content).map_err(|errs| {
        errs.into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    Ok(ParsedImport {
        suggested_name: file_name_hint.map(strip_ext),
        actions: parsed.actions,
        path_entries: parsed.path_entries,
    })
}

fn strip_ext(name: &str) -> String {
    std::path::Path::new(name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "导入方案".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_and_import_env_and_json_roundtrip() {
        let actions = vec![
            VarAction::Set {
                key: "API_URL".into(),
                value: "https://api.example.com".into(),
            },
            VarAction::Unset {
                key: "HTTP_PROXY".into(),
            },
        ];
        let paths = vec![r"D:\Tools\jdk-21\bin".to_string()];

        // JSON roundtrip
        let json = serialize_export("联调环境", &actions, &paths, ExportFormat::Json).unwrap();
        let parsed_json = parse_import_content(&json, Some("qa.json")).unwrap();
        assert_eq!(parsed_json.suggested_name.as_deref(), Some("联调环境"));
        assert_eq!(parsed_json.actions, actions);
        assert_eq!(parsed_json.path_entries, paths);

        // .env roundtrip
        let env_txt = serialize_export("联调环境", &actions, &paths, ExportFormat::Env).unwrap();
        let parsed_env = parse_import_content(&env_txt, Some("qa.env")).unwrap();
        assert_eq!(parsed_env.actions, actions);
        assert_eq!(parsed_env.path_entries, paths);

        // Flat JSON object import
        let flat = r#"{"FOO": "bar", "OLD_KEY": null, "PATH": "D:\\Tools\\bin"}"#;
        let parsed_flat = parse_import_content(flat, Some("flat.json")).unwrap();
        assert_eq!(parsed_flat.actions.len(), 2);
        assert_eq!(parsed_flat.path_entries, vec![r"D:\Tools\bin"]);
    }
}
