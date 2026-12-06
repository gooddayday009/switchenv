pub mod pqc;

use crate::core::engine::{EngineError, StateStore};
use crate::core::model::{
    AppSettings, AppliedState, BackupKind, BackupPayload, ConfirmationRecord, HistoryActionKind,
    HistoryEntry, PendingRecovery, Profile,
};
use crate::i18n::{is_en, tr};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Encryption provider (Windows DPAPI in production; mock in tests).
pub trait CryptoProvider: Send + Sync {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String>;
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String>;
}

/// Encrypted payload stored for each profile (so variable values & Path entries are DPAPI-protected).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileSecretPayload {
    raw_text: String,
    path_entries: Vec<String>,
}

pub struct Storage {
    conn: Mutex<Connection>,
    crypto: Arc<dyn CryptoProvider>,
    read_only_error: Mutex<Option<String>>,
}

impl Storage {
    pub fn default_db_path() -> Result<PathBuf, EngineError> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| EngineError::Storage("无法获取 LOCALAPPDATA 目录".to_string()))?;
        let dir = base.join("SwitchEnv");
        std::fs::create_dir_all(&dir)
            .map_err(|e| EngineError::Storage(format!("创建数据目录失败：{}", e)))?;
        Ok(dir.join("switchenv.db"))
    }

    pub fn open_path(path: &Path, crypto: Arc<dyn CryptoProvider>) -> Result<Self, EngineError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EngineError::Storage(format!("创建数据库目录失败：{}", e)))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| EngineError::Storage(format!("打开 SQLite 数据库失败：{}", e)))?;
        Self::init(conn, crypto)
    }

    pub fn open_in_memory(crypto: Arc<dyn CryptoProvider>) -> Result<Self, EngineError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| EngineError::Storage(format!("打开内存 SQLite 失败：{}", e)))?;
        Self::init(conn, crypto)
    }

    fn init(conn: Connection, crypto: Arc<dyn CryptoProvider>) -> Result<Self, EngineError> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS schema_meta (
                 version INTEGER PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS profiles (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 note TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 payload_enc BLOB NOT NULL,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS applied_state (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 payload_enc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS confirmations (
                 profile_id TEXT PRIMARY KEY,
                 revision INTEGER NOT NULL,
                 payload_enc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pending_recovery (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 payload_enc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS backups (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 payload_enc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS history (
                 id TEXT PRIMARY KEY,
                 timestamp TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 success INTEGER NOT NULL,
                 error_code TEXT,
                 profile_id TEXT,
                 profile_revision INTEGER,
                 backup_id TEXT,
                 backup_kind TEXT,
                 FOREIGN KEY(backup_id) REFERENCES backups(id)
             );
             CREATE TABLE IF NOT EXISTS settings (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 payload_enc BLOB NOT NULL
             );
             INSERT OR IGNORE INTO schema_meta (version) VALUES (1);",
        )
        .map_err(|e| EngineError::Storage(format!("初始化数据库表结构失败：{}", e)))?;

        // Migrate legacy plaintext `settings(singleton, json)` table to encrypted `payload_enc`.
        let has_legacy_json_col: bool = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(settings)")
                .map_err(|e| EngineError::Storage(format!("检查 settings 表结构失败：{}", e)))?;
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| EngineError::Storage(e.to_string()))?
                .filter_map(|r| r.ok())
                .collect();
            cols.iter().any(|c| c == "json") && !cols.iter().any(|c| c == "payload_enc")
        };

        if has_legacy_json_col {
            let legacy_json: Option<String> = conn
                .query_row("SELECT json FROM settings WHERE singleton = 1", [], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|e| EngineError::Storage(e.to_string()))?;

            let migrated_blob: Option<Vec<u8>> = match legacy_json {
                Some(s) => {
                    let parsed: AppSettings = serde_json::from_str(&s).unwrap_or_default();
                    let plain = serde_json::to_vec(&parsed)
                        .map_err(|e| EngineError::Storage(format!("迁移设置序列化失败：{}", e)))?;
                    let enc = crypto
                        .encrypt(&plain)
                        .map_err(|e| EngineError::Storage(format!("迁移设置加密失败：{}", e)))?;
                    Some(enc)
                }
                None => None,
            };

            let tx = conn
                .unchecked_transaction()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            tx.execute_batch(
                "DROP TABLE settings;
                 CREATE TABLE settings (
                     singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                     payload_enc BLOB NOT NULL
                 );",
            )
            .map_err(|e| EngineError::Storage(format!("重建加密 settings 表失败：{}", e)))?;
            if let Some(blob) = migrated_blob {
                tx.execute(
                    "INSERT INTO settings (singleton, payload_enc) VALUES (1, ?1)",
                    params![blob],
                )
                .map_err(|e| EngineError::Storage(format!("写入迁移后加密设置失败：{}", e)))?;
            }
            tx.commit()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
            crypto,
            read_only_error: Mutex::new(None),
        })
    }

    pub fn read_only_error(&self) -> Option<String> {
        self.read_only_error.lock().unwrap().clone()
    }

    fn check_writable(&self) -> Result<(), EngineError> {
        if let Some(ref err) = *self.read_only_error.lock().unwrap() {
            let msg = if is_en() {
                format!(
                    "Database is in read-only protection mode ({}); original database file has been preserved",
                    err
                )
            } else {
                format!(
                    "数据库处于只读保护状态（{}），已保留原数据库文件",
                    err
                )
            };
            return Err(EngineError::Storage(msg));
        }
        Ok(())
    }

    fn mark_decrypt_error(&self, context: &str, err: &str) -> EngineError {
        let msg = if is_en() {
            format!("Failed to decrypt {} ({})", context, err)
        } else {
            format!("解密 {} 失败（{}）", context, err)
        };
        *self.read_only_error.lock().unwrap() = Some(msg.clone());
        EngineError::Storage(msg)
    }

    fn encrypt_json<T: Serialize>(&self, val: &T) -> Result<Vec<u8>, EngineError> {
        let json = serde_json::to_vec(val)
            .map_err(|e| EngineError::Storage(format!("序列化失败：{}", e)))?;
        self.crypto
            .encrypt(&json)
            .map_err(|e| EngineError::Storage(format!("加密失败：{}", e)))
    }

    fn decrypt_json<T: for<'de> Deserialize<'de>>(
        &self,
        blob: &[u8],
        context: &str,
    ) -> Result<T, EngineError> {
        let plain = self
            .crypto
            .decrypt(blob)
            .map_err(|e| self.mark_decrypt_error(context, &e))?;
        serde_json::from_slice(&plain)
            .map_err(|e| self.mark_decrypt_error(context, &e.to_string()))
    }

    /// Seed initial sample profiles when the database is completely empty (first launch).
    pub fn seed_default_profiles_if_empty(&self) -> Result<(), EngineError> {
        let count: i64 = {
            let conn = self.conn.lock().unwrap();
            conn.query_row("SELECT COUNT(*) FROM profiles", [], |r| r.get(0))
                .map_err(|e| EngineError::Storage(e.to_string()))?
        };
        if count > 0 {
            return Ok(());
        }
        if is_en() {
            self.create_profile(
                "Development",
                "Local dev API, log level, and debug settings",
                "# Local development environment\nAPI_BASE_URL=http://127.0.0.1:8080\nAPP_ENV=development\nLOG_LEVEL=debug",
                Vec::new(),
            )?;
            self.create_profile(
                "Staging",
                "Staging server API and integration parameters",
                "# Staging environment\nAPI_BASE_URL=https://staging-api.example.internal\nAPP_ENV=staging\nLOG_LEVEL=info",
                Vec::new(),
            )?;
            self.create_profile(
                "CLI Proxy",
                "Temporary local HTTP/HTTPS proxy; deactivate to restore",
                "# Temporary proxy configuration\nHTTP_PROXY=http://127.0.0.1:7890\nHTTPS_PROXY=http://127.0.0.1:7890\nNO_PROXY=localhost,127.0.0.1",
                Vec::new(),
            )?;
        } else {
            self.create_profile(
                "开发环境",
                "本地开发 API、日志级别和调试配置",
                "# 本地开发环境\nAPI_BASE_URL=http://127.0.0.1:8080\nAPP_ENV=development\nLOG_LEVEL=debug",
                Vec::new(),
            )?;
            self.create_profile(
                "联调环境",
                "测试服务器 API 与联调参数",
                "# 联调测试环境\nAPI_BASE_URL=https://staging-api.example.internal\nAPP_ENV=staging\nLOG_LEVEL=info",
                Vec::new(),
            )?;
            self.create_profile(
                "命令行代理",
                "临时启用本地 HTTP/HTTPS 代理，任务结束后停用恢复",
                "# 临时代理配置\nHTTP_PROXY=http://127.0.0.1:7890\nHTTPS_PROXY=http://127.0.0.1:7890\nNO_PROXY=localhost,127.0.0.1",
                Vec::new(),
            )?;
        }
        Ok(())
    }

    pub fn list_profiles(&self) -> Result<Vec<Profile>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, name, note, revision, payload_enc, created_at, updated_at
                 FROM profiles ORDER BY created_at ASC",
            )
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, u64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        let mut profiles = Vec::new();
        for row in rows {
            let (id, name, note, revision, blob, created_s, updated_s) =
                row.map_err(|e| EngineError::Storage(e.to_string()))?;
            let payload: ProfileSecretPayload = self.decrypt_json(&blob, "方案内容")?;
            let created_at = DateTime::parse_from_rfc3339(&created_s)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let updated_at = DateTime::parse_from_rfc3339(&updated_s)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            profiles.push(Profile {
                id,
                name,
                note,
                revision,
                raw_text: payload.raw_text,
                path_entries: payload.path_entries,
                created_at,
                updated_at,
            });
        }
        Ok(profiles)
    }

    pub fn get_profile(&self, id: &str) -> Result<Option<Profile>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, String, u64, Vec<u8>, String, String)> = conn
            .query_row(
                "SELECT id, name, note, revision, payload_enc, created_at, updated_at
                 FROM profiles WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        match row {
            None => Ok(None),
            Some((id, name, note, revision, blob, created_s, updated_s)) => {
                let payload: ProfileSecretPayload = self.decrypt_json(&blob, "方案内容")?;
                let created_at = DateTime::parse_from_rfc3339(&created_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                let updated_at = DateTime::parse_from_rfc3339(&updated_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                Ok(Some(Profile {
                    id,
                    name,
                    note,
                    revision,
                    raw_text: payload.raw_text,
                    path_entries: payload.path_entries,
                    created_at,
                    updated_at,
                }))
            }
        }
    }

    pub fn create_profile(
        &self,
        name: &str,
        note: &str,
        raw_text: &str,
        path_entries: Vec<String>,
    ) -> Result<Profile, EngineError> {
        self.check_writable()?;
        let now = Utc::now();
        let profile = Profile {
            id: Uuid::new_v4().to_string(),
            name: name.trim().to_string(),
            note: note.trim().to_string(),
            revision: 1,
            raw_text: raw_text.to_string(),
            path_entries,
            created_at: now,
            updated_at: now,
        };
        let payload_enc = self.encrypt_json(&ProfileSecretPayload {
            raw_text: profile.raw_text.clone(),
            path_entries: profile.path_entries.clone(),
        })?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO profiles (id, name, note, revision, payload_enc, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                profile.id,
                profile.name,
                profile.note,
                profile.revision,
                payload_enc,
                profile.created_at.to_rfc3339(),
                profile.updated_at.to_rfc3339(),
            ],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(profile)
    }

    /// Save updated profile content (text and/or path_entries) in one SQLite transaction:
    /// backs up the previous revision, bumps revision, and records a HistoryEntry.
    pub fn update_profile_content(
        &self,
        profile_id: &str,
        new_raw_text: &str,
        new_path_entries: Vec<String>,
        kind: HistoryActionKind,
        summary_override: Option<String>,
    ) -> Result<Profile, EngineError> {
        self.check_writable()?;
        let old = self
            .get_profile(profile_id)?
            .ok_or_else(|| EngineError::Storage(tr("找不到指定方案", "Profile not found").to_string()))?;

        if old.raw_text == new_raw_text && old.path_entries == new_path_entries {
            return Ok(old);
        }

        let now = Utc::now();
        let new_rev = old.revision + 1;
        let new_payload_enc = self.encrypt_json(&ProfileSecretPayload {
            raw_text: new_raw_text.to_string(),
            path_entries: new_path_entries.clone(),
        })?;

        let backup_id = Uuid::new_v4().to_string();
        let backup_payload = BackupPayload::ProfileContent {
            profile_id: old.id.clone(),
            profile_name: old.name.clone(),
            revision: old.revision,
            raw_text: old.raw_text.clone(),
            path_entries: old.path_entries.clone(),
        };
        let backup_enc = self.encrypt_json(&backup_payload)?;

        let summary = summary_override.unwrap_or_else(|| {
            if is_en() {
                format!(
                    "Saved profile \"{}\" (rev v{} -> v{})",
                    old.name, old.revision, new_rev
                )
            } else {
                format!("保存方案「{}」（修订 v{} → v{}）", old.name, old.revision, new_rev)
            }
        });

        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        tx.execute(
            "INSERT INTO backups (id, kind, created_at, payload_enc) VALUES (?1, ?2, ?3, ?4)",
            params![backup_id, "ProfileContent", now.to_rfc3339(), backup_enc],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;

        tx.execute(
            "UPDATE profiles SET revision = ?1, payload_enc = ?2, updated_at = ?3 WHERE id = ?4",
            params![new_rev, new_payload_enc, now.to_rfc3339(), profile_id],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;

        tx.execute(
            "INSERT INTO history (id, timestamp, kind, summary, success, error_code, profile_id, profile_revision, backup_id, backup_kind)
             VALUES (?1, ?2, ?3, ?4, 1, NULL, ?5, ?6, ?7, ?8)",
            params![
                Uuid::new_v4().to_string(),
                now.to_rfc3339(),
                serde_json::to_string(&kind).unwrap(),
                summary,
                profile_id,
                new_rev,
                backup_id,
                serde_json::to_string(&BackupKind::ProfileContent).unwrap(),
            ],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;

        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        Ok(Profile {
            id: old.id,
            name: old.name,
            note: old.note,
            revision: new_rev,
            raw_text: new_raw_text.to_string(),
            path_entries: new_path_entries,
            created_at: old.created_at,
            updated_at: now,
        })
    }

    pub fn rename_profile(
        &self,
        profile_id: &str,
        new_name: &str,
        new_note: Option<&str>,
    ) -> Result<(), EngineError> {
        self.check_writable()?;
        let conn = self.conn.lock().unwrap();
        if let Some(note) = new_note {
            conn.execute(
                "UPDATE profiles SET name = ?1, note = ?2, updated_at = ?3 WHERE id = ?4",
                params![new_name.trim(), note.trim(), Utc::now().to_rfc3339(), profile_id],
            )
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        } else {
            conn.execute(
                "UPDATE profiles SET name = ?1, updated_at = ?2 WHERE id = ?3",
                params![new_name.trim(), Utc::now().to_rfc3339(), profile_id],
            )
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn duplicate_profile(&self, profile_id: &str) -> Result<Profile, EngineError> {
        let src = self
            .get_profile(profile_id)?
            .ok_or_else(|| {
                EngineError::Storage(
                    tr("找不到要复制的方案", "Profile to duplicate not found").to_string(),
                )
            })?;
        let copy_name = if is_en() {
            format!("{} (Copy)", src.name)
        } else {
            format!("{} (副本)", src.name)
        };
        self.create_profile(&copy_name, &src.note, &src.raw_text, src.path_entries)
    }

    pub fn delete_profile(&self, profile_id: &str) -> Result<(), EngineError> {
        self.check_writable()?;
        if let Some(applied) = self.load_applied_state()? {
            if applied.profile_id == profile_id {
                return Err(EngineError::Blocked(
                    tr(
                        "不能删除正在启用的方案，请先停用后再删除",
                        "Cannot delete the active profile. Deactivate it first.",
                    )
                    .to_string(),
                ));
            }
        }
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM confirmations WHERE profile_id = ?1", params![profile_id])
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        conn.execute("DELETE FROM profiles WHERE id = ?1", params![profile_id])
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn record_history_entry(&self, entry: &HistoryEntry) -> Result<(), EngineError> {
        self.check_writable()?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        insert_history_row(&tx, entry)?;
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persist a PQC-encrypted backup payload together with its history entry in one transaction.
    pub fn record_backup_with_history(
        &self,
        backup_id: &str,
        kind_tag: &str,
        payload: &BackupPayload,
        entry: &HistoryEntry,
    ) -> Result<(), EngineError> {
        self.check_writable()?;
        let backup_enc = self.encrypt_json(payload)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO backups (id, kind, created_at, payload_enc) VALUES (?1, ?2, ?3, ?4)",
            params![backup_id, kind_tag, Utc::now().to_rfc3339(), backup_enc],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        insert_history_row(&tx, entry)?;
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn save_manual_backup(&self, payload: &BackupPayload) -> Result<HistoryEntry, EngineError> {
        self.check_writable()?;
        let now = Utc::now();
        let backup_id = Uuid::new_v4().to_string();
        let backup_enc = self.encrypt_json(payload)?;
        let (summary, kind_str, bkind) = match payload {
            BackupPayload::UserEnvSnapshot { description, .. } => (
                description.clone(),
                "UserEnvSnapshot",
                BackupKind::UserEnvSnapshot,
            ),
            BackupPayload::SystemEnvSnapshot { description, .. } => (
                description.clone(),
                "SystemEnvSnapshot",
                BackupKind::SystemEnvSnapshot,
            ),
            BackupPayload::ProfileContent { profile_name, .. } => (
                if is_en() {
                    format!("Manual backup of profile \"{}\"", profile_name)
                } else {
                    format!("手动备份方案「{}」", profile_name)
                },
                "ProfileContent",
                BackupKind::ProfileContent,
            ),
        };
        let entry = HistoryEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            kind: HistoryActionKind::ManualBackup,
            summary,
            success: true,
            error_code: None,
            profile_id: None,
            profile_revision: None,
            backup_id: Some(backup_id.clone()),
            backup_kind: Some(bkind),
        };

        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO backups (id, kind, created_at, payload_enc) VALUES (?1, ?2, ?3, ?4)",
            params![backup_id, kind_str, now.to_rfc3339(), backup_enc],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        insert_history_row(&tx, &entry)?;
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(entry)
    }

    /// List history metadata (never decrypts backup payloads).
    pub fn list_history(&self, limit: usize) -> Result<Vec<HistoryEntry>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, kind, summary, success, error_code, profile_id, profile_revision, backup_id, backup_kind
                 FROM history ORDER BY timestamp DESC LIMIT ?1",
            )
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<u64>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        let mut list = Vec::new();
        for row in rows {
            let (id, ts, kind_s, summary, succ, err_code, pid, prev, bid, bkind_s) =
                row.map_err(|e| EngineError::Storage(e.to_string()))?;
            let timestamp = DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let kind: HistoryActionKind =
                serde_json::from_str(&kind_s).unwrap_or(HistoryActionKind::Apply);
            let backup_kind: Option<BackupKind> =
                bkind_s.and_then(|s| serde_json::from_str(&s).ok());
            list.push(HistoryEntry {
                id,
                timestamp,
                kind,
                summary,
                success: succ != 0,
                error_code: err_code,
                profile_id: pid,
                profile_revision: prev,
                backup_id: bid,
                backup_kind,
            });
        }
        Ok(list)
    }

    /// Decrypt a backup payload on demand for restore preview.
    pub fn load_backup(&self, backup_id: &str) -> Result<Option<BackupPayload>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_enc FROM backups WHERE id = ?1",
                params![backup_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        match blob {
            None => Ok(None),
            Some(b) => Ok(Some(self.decrypt_json(&b, "备份内容")?)),
        }
    }

    pub fn load_settings(&self) -> Result<AppSettings, EngineError> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_enc FROM settings WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        match blob {
            None => Ok(AppSettings::default()),
            Some(b) => self.decrypt_json(&b, "应用设置"),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), EngineError> {
        self.check_writable()?;
        let blob = self.encrypt_json(settings)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings (singleton, payload_enc) VALUES (1, ?1)",
            params![blob],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }
}

fn insert_history_row(tx: &rusqlite::Transaction<'_>, h: &HistoryEntry) -> Result<(), EngineError> {
    tx.execute(
        "INSERT INTO history (id, timestamp, kind, summary, success, error_code, profile_id, profile_revision, backup_id, backup_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            h.id,
            h.timestamp.to_rfc3339(),
            serde_json::to_string(&h.kind).unwrap(),
            h.summary,
            if h.success { 1 } else { 0 },
            h.error_code,
            h.profile_id,
            h.profile_revision,
            h.backup_id,
            h.backup_kind.map(|k| serde_json::to_string(&k).unwrap()),
        ],
    )
    .map_err(|e| EngineError::Storage(e.to_string()))?;
    Ok(())
}

impl StateStore for Storage {
    fn load_applied_state(&self) -> Result<Option<AppliedState>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_enc FROM applied_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        match blob {
            None => Ok(None),
            Some(b) => Ok(Some(self.decrypt_json(&b, "已应用状态")?)),
        }
    }

    fn load_pending_recovery(&self) -> Result<Option<PendingRecovery>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_enc FROM pending_recovery WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        match blob {
            None => Ok(None),
            Some(b) => Ok(Some(self.decrypt_json(&b, "待恢复记录")?)),
        }
    }

    fn load_confirmation(&self, profile_id: &str) -> Result<Option<ConfirmationRecord>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_enc FROM confirmations WHERE profile_id = ?1",
                params![profile_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        match blob {
            None => Ok(None),
            Some(b) => Ok(Some(self.decrypt_json(&b, "确认记录")?)),
        }
    }

    fn begin_switch_tx(
        &self,
        backup_id: &str,
        backup: &BackupPayload,
        pending: &PendingRecovery,
    ) -> Result<(), EngineError> {
        self.check_writable()?;
        let backup_enc = self.encrypt_json(backup)?;
        let pending_enc = self.encrypt_json(pending)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO backups (id, kind, created_at, payload_enc) VALUES (?1, ?2, ?3, ?4)",
            params![
                backup_id,
                "UserEnvSnapshot",
                Utc::now().to_rfc3339(),
                backup_enc
            ],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO pending_recovery (singleton, payload_enc) VALUES (1, ?1)",
            params![pending_enc],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    fn update_pending_recovery(&self, pending: &PendingRecovery) -> Result<(), EngineError> {
        self.check_writable()?;
        let pending_enc = self.encrypt_json(pending)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO pending_recovery (singleton, payload_enc) VALUES (1, ?1)",
            params![pending_enc],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    fn commit_switch_tx(
        &self,
        new_applied: Option<&AppliedState>,
        confirmation: Option<&ConfirmationRecord>,
        history: &HistoryEntry,
    ) -> Result<(), EngineError> {
        self.check_writable()?;
        let applied_enc = match new_applied {
            Some(a) => Some(self.encrypt_json(a)?),
            None => None,
        };
        let conf_enc = match confirmation {
            Some(c) => Some((c.profile_id.clone(), c.revision, self.encrypt_json(c)?)),
            None => None,
        };

        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        match applied_enc {
            Some(blob) => {
                tx.execute(
                    "INSERT OR REPLACE INTO applied_state (singleton, payload_enc) VALUES (1, ?1)",
                    params![blob],
                )
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            }
            None => {
                tx.execute("DELETE FROM applied_state WHERE singleton = 1", [])
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
            }
        }

        if let Some((pid, rev, blob)) = conf_enc {
            tx.execute(
                "INSERT OR REPLACE INTO confirmations (profile_id, revision, payload_enc) VALUES (?1, ?2, ?3)",
                params![pid, rev, blob],
            )
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        }

        insert_history_row(&tx, history)?;

        tx.execute("DELETE FROM pending_recovery WHERE singleton = 1", [])
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    fn clear_pending_recovery_and_record(
        &self,
        new_applied: Option<&AppliedState>,
        history: &HistoryEntry,
    ) -> Result<(), EngineError> {
        self.check_writable()?;
        let applied_enc = match new_applied {
            Some(a) => Some(self.encrypt_json(a)?),
            None => None,
        };
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        match applied_enc {
            Some(blob) => {
                tx.execute(
                    "INSERT OR REPLACE INTO applied_state (singleton, payload_enc) VALUES (1, ?1)",
                    params![blob],
                )
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            }
            None => {
                tx.execute("DELETE FROM applied_state WHERE singleton = 1", [])
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
            }
        }
        insert_history_row(&tx, history)?;
        tx.execute("DELETE FROM pending_recovery WHERE singleton = 1", [])
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }
}
