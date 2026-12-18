pub mod key_guard;
pub mod pqc;

use crate::core::engine::{EngineError, StateStore};
use crate::core::model::{
    default_env_audit_watch_rules, AppSettings, AppliedState, BackupKind, BackupPayload,
    ConfirmationRecord, EnvAccessCaptureChannel, EnvAccessKind, EnvAccessLogEntry, EnvAccessOrigin,
    EnvAuditPersistedMeta, EnvAuditWatchRule, EnvScope, EnvWatchFilter, HistoryActionKind,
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
             CREATE TABLE IF NOT EXISTS env_access_logs (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 id TEXT NOT NULL UNIQUE,
                 ts_unix_ms INTEGER NOT NULL,
                 timestamp TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 origin TEXT NOT NULL,
                 channel TEXT NOT NULL,
                 access_kind TEXT NOT NULL,
                 target_key TEXT NOT NULL,
                 item_count INTEGER NOT NULL DEFAULT 1,
                 process_id INTEGER NOT NULL,
                 process_name TEXT NOT NULL,
                 process_path TEXT NOT NULL,
                 parent_pid INTEGER,
                 parent_name TEXT,
                 hit INTEGER NOT NULL,
                 detail TEXT NOT NULL,
                 is_background_check INTEGER NOT NULL DEFAULT 0,
                 event_record_id INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_env_access_logs_ts
                 ON env_access_logs(ts_unix_ms DESC, seq DESC);
             CREATE UNIQUE INDEX IF NOT EXISTS idx_env_access_logs_evt_rec
                 ON env_access_logs(event_record_id) WHERE event_record_id IS NOT NULL;
             CREATE TABLE IF NOT EXISTS env_audit_meta (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 enabled INTEGER NOT NULL DEFAULT 1,
                 sacl_offline INTEGER NOT NULL DEFAULT 1,
                 fold_self_check INTEGER NOT NULL DEFAULT 1,
                 max_entries INTEGER NOT NULL DEFAULT 5000,
                 filter_enabled INTEGER NOT NULL DEFAULT 1,
                 watch_active_profile INTEGER NOT NULL DEFAULT 1,
                 watch_rules_json TEXT,
                 active_profile_keys_json TEXT NOT NULL DEFAULT '[]',
                 last_security_record_id INTEGER NOT NULL DEFAULT 0,
                 sacl_configured_by_app INTEGER NOT NULL DEFAULT 0,
                 prev_audit_registry_flags INTEGER,
                 prev_user_sacl_sddl TEXT,
                 prev_system_sacl_sddl TEXT
             );
             INSERT OR IGNORE INTO env_audit_meta (singleton) VALUES (1);
             INSERT OR IGNORE INTO schema_meta (version) VALUES (1);",
        )
        .map_err(|e| EngineError::Storage(format!("初始化数据库表结构失败：{}", e)))?;

        Self::migrate_env_audit_meta_columns(&conn)?;

        // Migrate legacy plaintext `settings(singleton, json)` table to encrypted `payload_enc`
        // if `crypto` is currently unlocked; if locked, defer safely without dropping the table.
        Self::migrate_legacy_settings_if_unlocked(&conn, crypto.as_ref(), true)?;

        Ok(Self {
            conn: Mutex::new(conn),
            crypto,
            read_only_error: Mutex::new(None),
        })
    }

    fn migrate_env_audit_meta_columns(conn: &Connection) -> Result<(), EngineError> {
        let cols: Vec<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(env_audit_meta)")
                .map_err(|e| EngineError::Storage(format!("检查 env_audit_meta 表结构失败：{}", e)))?;
            let list: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| EngineError::Storage(e.to_string()))?
                .filter_map(|r| r.ok())
                .collect();
            list
        };

        let alter_stmts = [
            (
                "filter_enabled",
                "ALTER TABLE env_audit_meta ADD COLUMN filter_enabled INTEGER NOT NULL DEFAULT 1",
            ),
            (
                "watch_active_profile",
                "ALTER TABLE env_audit_meta ADD COLUMN watch_active_profile INTEGER NOT NULL DEFAULT 1",
            ),
            (
                "watch_rules_json",
                "ALTER TABLE env_audit_meta ADD COLUMN watch_rules_json TEXT",
            ),
            (
                "active_profile_keys_json",
                "ALTER TABLE env_audit_meta ADD COLUMN active_profile_keys_json TEXT NOT NULL DEFAULT '[]'",
            ),
        ];

        for (col_name, sql) in alter_stmts {
            if !cols.iter().any(|c| c == col_name) {
                conn.execute(sql, [])
                    .map_err(|e| EngineError::Storage(format!("迁移 env_audit_meta.{} 失败：{}", col_name, e)))?;
            }
        }
        Ok(())
    }

    fn migrate_legacy_settings_if_unlocked(
        conn: &Connection,
        crypto: &dyn CryptoProvider,
        defer_if_locked: bool,
    ) -> Result<(), EngineError> {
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

        if !has_legacy_json_col {
            return Ok(());
        }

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
                match crypto.encrypt(&plain) {
                    Ok(enc) => Some(enc),
                    Err(e) if defer_if_locked && key_guard::is_locked_crypto_error(&e) => {
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(EngineError::Storage(format!("迁移设置加密失败：{}", e)));
                    }
                }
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
        Ok(())
    }

    pub fn read_only_error(&self) -> Option<String> {
        self.read_only_error.lock().unwrap().clone()
    }

    pub fn clear_read_only_error(&self) {
        *self.read_only_error.lock().unwrap() = None;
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
        if !key_guard::is_locked_crypto_error(err) {
            *self.read_only_error.lock().unwrap() = Some(msg.clone());
        }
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

    /// Import a snapshot of profiles (e.g. from a cross-PC `.swenvkey` `TransferBundle`)
    /// encrypted under the currently unlocked `CryptoProvider` in a single SQLite transaction.
    pub fn import_profiles_snapshot(
        &self,
        profiles: &[Profile],
        overwrite_existing_ids: bool,
    ) -> Result<usize, EngineError> {
        self.check_writable()?;
        if profiles.is_empty() {
            return Ok(0);
        }
        let mut prepared = Vec::with_capacity(profiles.len());
        for p in profiles {
            let enc = self.encrypt_json(&ProfileSecretPayload {
                raw_text: p.raw_text.clone(),
                path_entries: p.path_entries.clone(),
            })?;
            prepared.push((p, enc));
        }

        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        let mut imported = 0usize;
        for (p, enc) in prepared {
            let sql = if overwrite_existing_ids {
                "INSERT OR REPLACE INTO profiles (id, name, note, revision, payload_enc, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
            } else {
                "INSERT OR IGNORE INTO profiles (id, name, note, revision, payload_enc, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
            };
            let affected = tx
                .execute(
                    sql,
                    params![
                        p.id,
                        p.name,
                        p.note,
                        p.revision,
                        enc,
                        p.created_at.to_rfc3339(),
                        p.updated_at.to_rfc3339(),
                    ],
                )
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            imported += affected;
        }
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(imported)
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
        Self::migrate_legacy_settings_if_unlocked(&conn, self.crypto.as_ref(), false)?;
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
        Self::migrate_legacy_settings_if_unlocked(&conn, self.crypto.as_ref(), false)?;
        conn.execute(
            "INSERT OR REPLACE INTO settings (singleton, payload_enc) VALUES (1, ?1)",
            params![blob],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        let max_entries = settings.normalized_audit_max_entries() as i64;
        let rules_json = serde_json::to_string(&settings.env_audit_rules)
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        conn.execute(
            "UPDATE env_audit_meta
             SET enabled = ?1,
                 sacl_offline = ?2,
                 fold_self_check = ?3,
                 max_entries = ?4,
                 filter_enabled = ?5,
                 watch_active_profile = ?6,
                 watch_rules_json = ?7
             WHERE singleton = 1",
            params![
                if settings.env_audit_enabled { 1 } else { 0 },
                if settings.env_audit_sacl_offline { 1 } else { 0 },
                if settings.env_audit_fold_self_check { 1 } else { 0 },
                max_entries,
                if settings.env_audit_filter_enabled { 1 } else { 0 },
                if settings.env_audit_watch_active_profile { 1 } else { 0 },
                rules_json,
            ],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Self::prune_env_access_logs_conn(&conn, max_entries as usize, true)?;
        Ok(())
    }

    /// Synchronize plaintext audit metadata (rules, switches, and active profile variable names — never values)
    /// once the database is unlocked at startup or after unlock.
    pub fn sync_env_audit_meta_from_unlocked(
        &self,
        settings: &AppSettings,
        applied: Option<&AppliedState>,
    ) -> Result<(), EngineError> {
        let max_entries = settings.normalized_audit_max_entries() as i64;
        let rules_json = serde_json::to_string(&settings.env_audit_rules)
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        let active_keys_json = serde_json::to_string(&extract_applied_key_names(applied))
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE env_audit_meta
             SET enabled = ?1,
                 sacl_offline = ?2,
                 fold_self_check = ?3,
                 max_entries = ?4,
                 filter_enabled = ?5,
                 watch_active_profile = ?6,
                 watch_rules_json = ?7,
                 active_profile_keys_json = ?8
             WHERE singleton = 1",
            params![
                if settings.env_audit_enabled { 1 } else { 0 },
                if settings.env_audit_sacl_offline { 1 } else { 0 },
                if settings.env_audit_fold_self_check { 1 } else { 0 },
                max_entries,
                if settings.env_audit_filter_enabled { 1 } else { 0 },
                if settings.env_audit_watch_active_profile { 1 } else { 0 },
                rules_json,
                active_keys_json,
            ],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_env_watch_filter(&self) -> EnvWatchFilter {
        self.load_env_audit_meta()
            .map(|m| EnvWatchFilter::from_meta(&m))
            .unwrap_or_default()
    }

    pub fn load_env_audit_meta(&self) -> Result<EnvAuditPersistedMeta, EngineError> {
        let conn = self.conn.lock().unwrap();
        Self::load_env_audit_meta_conn(&conn)
    }

    fn load_env_audit_meta_conn(conn: &Connection) -> Result<EnvAuditPersistedMeta, EngineError> {
        let row = conn
            .query_row(
                "SELECT enabled, sacl_offline, fold_self_check, max_entries,
                        last_security_record_id, sacl_configured_by_app,
                        prev_audit_registry_flags, prev_user_sacl_sddl, prev_system_sacl_sddl,
                        filter_enabled, watch_active_profile, watch_rules_json, active_profile_keys_json
                 FROM env_audit_meta WHERE singleton = 1",
                [],
                |r| {
                    let watch_rules_raw: Option<String> = r.get(11)?;
                    let watch_rules: Vec<EnvAuditWatchRule> = match watch_rules_raw {
                        Some(ref s) => serde_json::from_str(s)
                            .unwrap_or_else(|_| default_env_audit_watch_rules()),
                        None => default_env_audit_watch_rules(),
                    };
                    let active_keys_raw: Option<String> = r.get(12)?;
                    let active_profile_keys: Vec<String> = active_keys_raw
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_default();

                    Ok(EnvAuditPersistedMeta {
                        enabled: r.get::<_, i64>(0)? != 0,
                        sacl_offline: r.get::<_, i64>(1)? != 0,
                        fold_self_check: r.get::<_, i64>(2)? != 0,
                        max_entries: (r.get::<_, i64>(3)?.clamp(200, 50_000)) as usize,
                        filter_enabled: r.get::<_, i64>(9)? != 0,
                        watch_active_profile: r.get::<_, i64>(10)? != 0,
                        watch_rules,
                        active_profile_keys,
                        last_security_record_id: r.get::<_, i64>(4)?.max(0) as u64,
                        sacl_configured_by_app: r.get::<_, i64>(5)? != 0,
                        prev_audit_registry_flags: r.get::<_, Option<i64>>(6)?.map(|v| v as u32),
                        prev_user_sacl_sddl: r.get::<_, Option<String>>(7)?,
                        prev_system_sacl_sddl: r.get::<_, Option<String>>(8)?,
                    })
                },
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(row.unwrap_or_default())
    }

    pub fn update_env_audit_sacl_state(
        &self,
        configured_by_app: bool,
        prev_audit_registry_flags: Option<u32>,
        prev_user_sacl_sddl: Option<&str>,
        prev_system_sacl_sddl: Option<&str>,
    ) -> Result<(), EngineError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE env_audit_meta
             SET sacl_configured_by_app = ?1,
                 prev_audit_registry_flags = ?2,
                 prev_user_sacl_sddl = ?3,
                 prev_system_sacl_sddl = ?4
             WHERE singleton = 1",
            params![
                if configured_by_app { 1 } else { 0 },
                prev_audit_registry_flags.map(|v| v as i64),
                prev_user_sacl_sddl,
                prev_system_sacl_sddl,
            ],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn update_last_security_record_id(&self, record_id: u64) -> Result<(), EngineError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE env_audit_meta
             SET last_security_record_id = MAX(last_security_record_id, ?1)
             WHERE singleton = 1",
            params![record_id as i64],
        )
        .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn record_env_access_logs(
        &self,
        entries: &[EnvAccessLogEntry],
    ) -> Result<usize, EngineError> {
        self.record_env_access_logs_with_wake_hint(entries)
            .map(|(inserted, _)| inserted)
    }

    /// Batch-insert metadata-only environment read audit entries (works even while PQC crypto is locked).
    /// Returns `(inserted_rows, should_wake_ui)` where `should_wake_ui` is also true when a live
    /// `KernelEtw` event collided with a cross-process `SelfHook` row written moments earlier by `switchenv-cli`.
    pub fn record_env_access_logs_with_wake_hint(
        &self,
        entries: &[EnvAccessLogEntry],
    ) -> Result<(usize, bool), EngineError> {
        if entries.is_empty() {
            return Ok((0, false));
        }
        let mut conn = self.conn.lock().unwrap();
        let meta = Self::load_env_audit_meta_conn(&conn)?;
        if !meta.enabled {
            return Ok((0, false));
        }
        let tx = conn
            .transaction()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        let mut inserted = 0usize;
        let mut cross_proc_self_seen = false;
        let mut max_evt_id: Option<u64> = None;

        let offline_json = serde_json::to_string(&EnvAccessCaptureChannel::OfflineSacl).unwrap();
        let self_hook_json = serde_json::to_string(&EnvAccessCaptureChannel::SelfHook).unwrap();
        let etw_json = serde_json::to_string(&EnvAccessCaptureChannel::KernelEtw).unwrap();

        for e in entries {
            if let Some(rec_id) = e.event_record_id {
                max_evt_id = Some(max_evt_id.map_or(rec_id, |cur| cur.max(rec_id)));
            }
            let ts_ms = e.timestamp.timestamp_millis();
            let scope_json = serde_json::to_string(&e.scope).unwrap();

            if e.channel == EnvAccessCaptureChannel::OfflineSacl {
                let already_live: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM env_access_logs
                         WHERE ts_unix_ms BETWEEN ?1 AND ?2
                           AND process_id = ?3
                           AND scope = ?4
                           AND channel != ?5
                         LIMIT 1",
                        params![
                            ts_ms.saturating_sub(3_000),
                            ts_ms.saturating_add(3_000),
                            e.process_id as i64,
                            scope_json,
                            offline_json,
                        ],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|err| EngineError::Storage(err.to_string()))?;
                if already_live.is_some() {
                    continue;
                }
            } else if e.channel == EnvAccessCaptureChannel::KernelEtw {
                // Remove any coarser `OfflineSacl` row synced before the ETW buffer flushed
                let _ = tx.execute(
                    "DELETE FROM env_access_logs
                     WHERE ts_unix_ms BETWEEN ?1 AND ?2
                       AND process_id = ?3
                       AND scope = ?4
                       AND channel = ?5",
                    params![
                        ts_ms.saturating_sub(3_000),
                        ts_ms.saturating_add(3_000),
                        e.process_id as i64,
                        scope_json,
                        offline_json,
                    ],
                );
                let already_self: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM env_access_logs
                         WHERE ts_unix_ms BETWEEN ?1 AND ?2
                           AND process_id = ?3
                           AND scope = ?4
                           AND channel = ?5
                         LIMIT 1",
                        params![
                            ts_ms.saturating_sub(1_500),
                            ts_ms.saturating_add(1_500),
                            e.process_id as i64,
                            scope_json,
                            self_hook_json,
                        ],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|err| EngineError::Storage(err.to_string()))?;
                if already_self.is_some() {
                    cross_proc_self_seen = true;
                    continue;
                }
            } else if e.channel == EnvAccessCaptureChannel::SelfHook {
                // Prefer rich `SelfHook` over coarser `KernelEtw` or `OfflineSacl` for the same PID & scope
                let _ = tx.execute(
                    "DELETE FROM env_access_logs
                     WHERE ts_unix_ms BETWEEN ?1 AND ?2
                       AND process_id = ?3
                       AND scope = ?4
                       AND (channel = ?5 OR channel = ?6)",
                    params![
                        ts_ms.saturating_sub(3_000),
                        ts_ms.saturating_add(3_000),
                        e.process_id as i64,
                        scope_json,
                        etw_json,
                        offline_json,
                    ],
                );
            }

            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO env_access_logs (
                         id, ts_unix_ms, timestamp, scope, origin, channel, access_kind,
                         target_key, item_count, process_id, process_name, process_path,
                         parent_pid, parent_name, hit, detail, is_background_check, event_record_id
                     ) VALUES (
                         ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                         ?8, ?9, ?10, ?11, ?12,
                         ?13, ?14, ?15, ?16, ?17, ?18
                     )",
                    params![
                        e.id,
                        ts_ms,
                        e.timestamp.to_rfc3339(),
                        scope_json,
                        serde_json::to_string(&e.origin).unwrap(),
                        serde_json::to_string(&e.channel).unwrap(),
                        serde_json::to_string(&e.access_kind).unwrap(),
                        e.target_key,
                        e.item_count as i64,
                        e.process_id as i64,
                        e.process_name,
                        e.process_path,
                        e.parent_pid.map(|p| p as i64),
                        e.parent_name,
                        if e.hit { 1 } else { 0 },
                        e.detail,
                        if e.is_background_check { 1 } else { 0 },
                        e.event_record_id.map(|r| r as i64),
                    ],
                )
                .map_err(|err| EngineError::Storage(err.to_string()))?;
            inserted += changed;
        }

        if let Some(rec_id) = max_evt_id {
            tx.execute(
                "UPDATE env_audit_meta
                 SET last_security_record_id = MAX(last_security_record_id, ?1)
                 WHERE singleton = 1",
                params![rec_id as i64],
            )
            .map_err(|err| EngineError::Storage(err.to_string()))?;
        }

        tx.commit()
            .map_err(|err| EngineError::Storage(err.to_string()))?;

        if inserted > 0 {
            Self::prune_env_access_logs_conn(&conn, meta.max_entries, false)?;
        }
        Ok((inserted, inserted > 0 || cross_proc_self_seen))
    }

    fn prune_env_access_logs_conn(
        conn: &Connection,
        max_entries: usize,
        force: bool,
    ) -> Result<(), EngineError> {
        let cap = max_entries.clamp(200, 50_000);
        let slack = if force { 0 } else { 64 };
        let cutoff_seq: Option<i64> = conn
            .query_row(
                "SELECT seq FROM env_access_logs ORDER BY seq DESC LIMIT 1 OFFSET ?1",
                params![(cap + slack) as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        if cutoff_seq.is_some() {
            let exact_cutoff: Option<i64> = conn
                .query_row(
                    "SELECT seq FROM env_access_logs ORDER BY seq DESC LIMIT 1 OFFSET ?1",
                    params![cap as i64],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(seq_limit) = exact_cutoff {
                conn.execute(
                    "DELETE FROM env_access_logs WHERE seq <= ?1",
                    params![seq_limit],
                )
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            }
        }
        Ok(())
    }

    pub fn list_env_access_logs(
        &self,
        limit: usize,
        include_background_checks: bool,
    ) -> Result<Vec<EnvAccessLogEntry>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let sql = if include_background_checks {
            "SELECT id, timestamp, scope, origin, channel, access_kind, target_key,
                    item_count, process_id, process_name, process_path, parent_pid,
                    parent_name, hit, detail, is_background_check, event_record_id
             FROM env_access_logs
             ORDER BY ts_unix_ms DESC, seq DESC
             LIMIT ?1"
        } else {
            "SELECT id, timestamp, scope, origin, channel, access_kind, target_key,
                    item_count, process_id, process_name, process_path, parent_pid,
                    parent_name, hit, detail, is_background_check, event_record_id
             FROM env_access_logs
             WHERE is_background_check = 0
             ORDER BY ts_unix_ms DESC, seq DESC
             LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, Option<i64>>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, i64>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, i64>(15)?,
                    r.get::<_, Option<i64>>(16)?,
                ))
            })
            .map_err(|e| EngineError::Storage(e.to_string()))?;

        let mut list = Vec::new();
        for row in rows {
            let (
                id,
                ts,
                scope_s,
                origin_s,
                chan_s,
                kind_s,
                target_key,
                item_count,
                pid,
                pname,
                ppath,
                ppid,
                pparent_name,
                hit,
                detail,
                bg_chk,
                evt_rec,
            ) = row.map_err(|e| EngineError::Storage(e.to_string()))?;
            let timestamp = DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let scope: EnvScope = serde_json::from_str(&scope_s).unwrap_or(EnvScope::User);
            let origin: EnvAccessOrigin =
                serde_json::from_str(&origin_s).unwrap_or(EnvAccessOrigin::External);
            let channel: EnvAccessCaptureChannel =
                serde_json::from_str(&chan_s).unwrap_or(EnvAccessCaptureChannel::KernelEtw);
            let access_kind: EnvAccessKind =
                serde_json::from_str(&kind_s).unwrap_or(EnvAccessKind::SingleKey);
            list.push(EnvAccessLogEntry {
                id,
                timestamp,
                scope,
                origin,
                channel,
                access_kind,
                target_key,
                item_count: item_count.max(1) as u32,
                process_id: pid.max(0) as u32,
                process_name: pname,
                process_path: ppath,
                parent_pid: ppid.map(|p| p.max(0) as u32),
                parent_name: pparent_name,
                hit: hit != 0,
                detail,
                is_background_check: bg_chk != 0,
                event_record_id: evt_rec.map(|v| v.max(0) as u64),
            });
        }
        Ok(list)
    }

    pub fn count_env_access_logs(
        &self,
        include_background_checks: bool,
    ) -> Result<(usize, usize), EngineError> {
        let conn = self.conn.lock().unwrap();
        let ext_json = serde_json::to_string(&EnvAccessOrigin::External).unwrap();
        let sql = if include_background_checks {
            "SELECT
                COALESCE(SUM(CASE WHEN origin = ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN origin != ?1 THEN 1 ELSE 0 END), 0)
             FROM env_access_logs"
        } else {
            "SELECT
                COALESCE(SUM(CASE WHEN origin = ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN origin != ?1 THEN 1 ELSE 0 END), 0)
             FROM env_access_logs
             WHERE is_background_check = 0"
        };
        let (ext, self_cnt): (i64, i64) = conn
            .query_row(sql, params![ext_json], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok((ext.max(0) as usize, self_cnt.max(0) as usize))
    }

    pub fn clear_env_access_logs(&self) -> Result<(), EngineError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM env_access_logs", [])
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Reconcile existing database rows after importing a new master keypair from another PC:
    /// - Rows that decrypt cleanly under the newly unlocked keypair are 100% preserved (e.g. copied DB).
    /// - Residual rows encrypted under a previous local keypair are removed in one transaction
    ///   (detaching `history.backup_id` foreign keys before deleting undecryptable `backups`, and
    ///   re-encrypting `fallback_settings` if `settings` belonged to the old keypair) without
    ///   triggering `mark_decrypt_error`, then clearing `read_only_error`.
    pub fn reconcile_after_key_import(
        &self,
        fallback_settings: Option<&AppSettings>,
    ) -> Result<usize, EngineError> {
        // Ensure crypto provider is currently unlocked before probing rows.
        let _ = self
            .crypto
            .encrypt(b"")
            .map_err(|e| EngineError::Storage(format!("密钥未解锁，无法对账数据库：{}", e)))?;

        let fallback_settings_blob = match fallback_settings {
            Some(s) => Some(self.encrypt_json(s)?),
            None => None,
        };

        let cleaned = {
            let mut conn = self.conn.lock().unwrap();
            Self::migrate_legacy_settings_if_unlocked(&conn, self.crypto.as_ref(), false)?;

            let tx = conn
                .transaction()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            let mut removed = 0usize;

            // 1. confirmations
            let bad_confirmations: Vec<String> = {
                let mut stmt = tx
                    .prepare("SELECT profile_id, payload_enc FROM confirmations")
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                let mut bad = Vec::new();
                for row in rows {
                    let (pid, blob) = row.map_err(|e| EngineError::Storage(e.to_string()))?;
                    if self.crypto.decrypt(&blob).is_err() {
                        bad.push(pid);
                    }
                }
                bad
            };
            for pid in &bad_confirmations {
                removed += tx
                    .execute("DELETE FROM confirmations WHERE profile_id = ?1", params![pid])
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
            }

            // 2. profiles
            let bad_profiles: Vec<String> = {
                let mut stmt = tx
                    .prepare("SELECT id, payload_enc FROM profiles")
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                let mut bad = Vec::new();
                for row in rows {
                    let (id, blob) = row.map_err(|e| EngineError::Storage(e.to_string()))?;
                    if self.crypto.decrypt(&blob).is_err() {
                        bad.push(id);
                    }
                }
                bad
            };
            for id in &bad_profiles {
                let _ = tx
                    .execute("DELETE FROM confirmations WHERE profile_id = ?1", params![id])
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                removed += tx
                    .execute("DELETE FROM profiles WHERE id = ?1", params![id])
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
            }

            // 3. applied_state
            let applied_blob: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT payload_enc FROM applied_state WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(blob) = applied_blob {
                match self.crypto.decrypt(&blob).ok().and_then(|p| serde_json::from_slice::<AppliedState>(&p).ok()) {
                    Some(valid_applied) => {
                        update_active_profile_keys_tx(&tx, Some(&valid_applied))?;
                    }
                    None => {
                        removed += tx
                            .execute("DELETE FROM applied_state WHERE singleton = 1", [])
                            .map_err(|e| EngineError::Storage(e.to_string()))?;
                        update_active_profile_keys_tx(&tx, None)?;
                    }
                }
            } else {
                update_active_profile_keys_tx(&tx, None)?;
            }

            // 4. pending_recovery
            let pending_blob: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT payload_enc FROM pending_recovery WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(blob) = pending_blob {
                if self.crypto.decrypt(&blob).is_err() {
                    removed += tx
                        .execute("DELETE FROM pending_recovery WHERE singleton = 1", [])
                        .map_err(|e| EngineError::Storage(e.to_string()))?;
                }
            }

            // 5. backups (detach history foreign key before deleting backup rows)
            let bad_backups: Vec<String> = {
                let mut stmt = tx
                    .prepare("SELECT id, payload_enc FROM backups")
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                let mut bad = Vec::new();
                for row in rows {
                    let (bid, blob) = row.map_err(|e| EngineError::Storage(e.to_string()))?;
                    if self.crypto.decrypt(&blob).is_err() {
                        bad.push(bid);
                    }
                }
                bad
            };
            for bid in &bad_backups {
                tx.execute(
                    "UPDATE history SET backup_id = NULL, backup_kind = NULL WHERE backup_id = ?1",
                    params![bid],
                )
                .map_err(|e| EngineError::Storage(e.to_string()))?;
                removed += tx
                    .execute("DELETE FROM backups WHERE id = ?1", params![bid])
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
            }

            // 6. settings
            let settings_blob: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT payload_enc FROM settings WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(blob) = settings_blob {
                if self.crypto.decrypt(&blob).is_err() {
                    removed += 1;
                    match fallback_settings_blob {
                        Some(ref fb) => {
                            tx.execute(
                                "INSERT OR REPLACE INTO settings (singleton, payload_enc) VALUES (1, ?1)",
                                params![fb],
                            )
                            .map_err(|e| EngineError::Storage(e.to_string()))?;
                        }
                        None => {
                            tx.execute("DELETE FROM settings WHERE singleton = 1", [])
                                .map_err(|e| EngineError::Storage(e.to_string()))?;
                        }
                    }
                }
            }

            tx.commit()
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            removed
        };

        self.clear_read_only_error();
        Ok(cleaned)
    }
}

fn extract_applied_key_names(applied: Option<&AppliedState>) -> Vec<String> {
    match applied {
        None => Vec::new(),
        Some(a) => a.managed_keys.values().map(|m| m.key.clone()).collect(),
    }
}

fn update_active_profile_keys_tx(
    tx: &rusqlite::Transaction<'_>,
    applied: Option<&AppliedState>,
) -> Result<(), EngineError> {
    let keys_json = serde_json::to_string(&extract_applied_key_names(applied))
        .map_err(|e| EngineError::Storage(e.to_string()))?;
    tx.execute(
        "UPDATE env_audit_meta SET active_profile_keys_json = ?1 WHERE singleton = 1",
        params![keys_json],
    )
    .map_err(|e| EngineError::Storage(e.to_string()))?;
    Ok(())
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
        update_active_profile_keys_tx(&tx, new_applied)?;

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
        update_active_profile_keys_tx(&tx, new_applied)?;
        insert_history_row(&tx, history)?;
        tx.execute("DELETE FROM pending_recovery WHERE singleton = 1", [])
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{AppearanceSetting, BaselineValue, CloseBehavior};
    use crate::i18n::Language;
    use crate::storage::key_guard::LockableCrypto;
    use crate::storage::pqc::PqcEnvelopeCrypto;
    use std::collections::BTreeMap;

    #[test]
    fn locked_open_with_legacy_plaintext_settings_defers_migration_until_unlocked() {
        let db_path = std::env::temp_dir().join(format!("switchenv_legacy_set_{}.db", Uuid::new_v4()));
        let expected_settings = AppSettings {
            appearance: AppearanceSetting::Dark,
            close_behavior: CloseBehavior::Exit,
            language: Some(Language::En),
            run_as_admin: true,
            launch_at_startup: true,
            cli_enabled: true,
            ..AppSettings::default()
        };

        // Create a pre-encryption SQLite DB containing legacy `settings(singleton, json)`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE settings (
                     singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                     json TEXT NOT NULL
                 );",
            )
            .unwrap();
            let raw_json = serde_json::to_string(&expected_settings).unwrap();
            conn.execute(
                "INSERT INTO settings (singleton, json) VALUES (1, ?1)",
                params![raw_json],
            )
            .unwrap();
        }

        // 1. Open `Storage` while `LockableCrypto` is LOCKED -> must NOT fail or drop the table!
        let lockable = Arc::new(LockableCrypto::new_locked());
        let storage = Storage::open_path(&db_path, lockable.clone()).unwrap();
        assert!(storage.read_only_error().is_none());

        // Calling `load_settings()` while still locked fails cleanly without poisoning `read_only_error`.
        assert!(storage.load_settings().is_err());
        assert!(storage.read_only_error().is_none());

        // 2. Unlock `LockableCrypto` -> `load_settings()` lazily migrates `settings(singleton, json)`
        //    to encrypted `payload_enc` and preserves every setting value!
        let pqc = Arc::new(PqcEnvelopeCrypto::generate_ephemeral().unwrap());
        lockable.unlock(pqc);

        let loaded = storage.load_settings().unwrap();
        assert_eq!(loaded, expected_settings);
        assert!(storage.read_only_error().is_none());

        // Subsequent `save_settings` and reload work seamlessly on the migrated `payload_enc` table.
        let mut updated = loaded.clone();
        updated.run_as_admin = false;
        storage.save_settings(&updated).unwrap();
        assert_eq!(storage.load_settings().unwrap(), updated);

        drop(storage);
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn reconcile_after_key_import_purges_old_key_rows_preserves_new_key_rows_and_respects_fk() {
        let key_b = Arc::new(PqcEnvelopeCrypto::generate_ephemeral().unwrap());
        let key_a = Arc::new(PqcEnvelopeCrypto::generate_ephemeral().unwrap());
        let lockable = Arc::new(LockableCrypto::new_unlocked(key_b));
        let storage = Storage::open_in_memory(lockable.clone()).unwrap();

        // Target PC B initially has seeded profiles, settings, and a manual backup+history row encrypted with `Key_B`.
        let old_prof = storage
            .create_profile("OldLocalProfile", "Encrypted with Key_B", "FOO=old", vec![])
            .unwrap();
        let old_settings = AppSettings {
            appearance: AppearanceSetting::Light,
            close_behavior: CloseBehavior::Tray,
            language: Some(Language::ZhCn),
            run_as_admin: false,
            launch_at_startup: false,
            cli_enabled: true,
            ..AppSettings::default()
        };
        storage.save_settings(&old_settings).unwrap();
        let mut snap_vals = BTreeMap::new();
        snap_vals.insert("FOO".to_string(), BaselineValue::Missing);
        let history_entry = storage
            .save_manual_backup(&BackupPayload::UserEnvSnapshot {
                description: "Old backup".to_string(),
                values: snap_vals,
                applied_profile_id: Some(old_prof.id.clone()),
            })
            .unwrap();
        assert!(history_entry.backup_id.is_some());

        // Now user imports `Key_A` from PC A (plus a profile snapshot from PC A).
        lockable.unlock(key_a.clone());

        // Reconcile removes undecryptable `Key_B` rows (detaching `history.backup_id` FK cleanly)
        // and re-encrypts `fallback_settings` under `Key_A`, leaving `read_only_error` None!
        let cleaned = storage
            .reconcile_after_key_import(Some(&old_settings))
            .unwrap();
        assert_eq!(cleaned, 3); // 1 profile + 1 backup + 1 settings row
        assert!(storage.read_only_error().is_none());
        assert!(storage.list_profiles().unwrap().is_empty());
        assert_eq!(storage.load_settings().unwrap(), old_settings);

        // History entry itself is preserved with `backup_id` detached (`None`)!
        let hist = storage.list_history(10).unwrap();
        assert_eq!(hist.len(), 1);
        assert!(hist[0].backup_id.is_none());

        // Import PC A's profile snapshot under `Key_A` -> 100% readable, and a second reconcile removes 0 rows!
        let imported_prof = Profile {
            id: Uuid::new_v4().to_string(),
            name: "ImportedFromPcA".to_string(),
            note: "Encrypted under Key_A".to_string(),
            revision: 3,
            raw_text: "API_KEY=from_pc_a".to_string(),
            path_entries: vec![r"C:\PcA\bin".to_string()],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        storage
            .import_profiles_snapshot(std::slice::from_ref(&imported_prof), true)
            .unwrap();
        assert_eq!(storage.reconcile_after_key_import(None).unwrap(), 0);
        assert_eq!(storage.list_profiles().unwrap(), vec![imported_prof]);
        assert!(storage.read_only_error().is_none());
    }

    #[test]
    fn env_access_logs_locked_write_cross_channel_dedup_and_pruning() {
        let lockable = Arc::new(LockableCrypto::new_locked());
        let storage = Storage::open_in_memory(lockable.clone()).unwrap();

        let now = Utc::now();
        // 1. Even while PQC crypto is LOCKED, external live ETW audit entries persist cleanly
        let etw_entry = EnvAccessLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            scope: EnvScope::User,
            origin: EnvAccessOrigin::External,
            channel: EnvAccessCaptureChannel::KernelEtw,
            access_kind: EnvAccessKind::SingleKey,
            target_key: "OPENAI_API_KEY".to_string(),
            item_count: 1,
            process_id: 4242,
            process_name: "python.exe".to_string(),
            process_path: r"C:\Python312\python.exe".to_string(),
            parent_pid: Some(1100),
            parent_name: Some("cmd.exe".to_string()),
            hit: true,
            detail: "STATUS_SUCCESS 0x0".to_string(),
            is_background_check: false,
            event_record_id: None,
        };
        assert_eq!(
            storage
                .record_env_access_logs(std::slice::from_ref(&etw_entry))
                .unwrap(),
            1
        );
        assert!(storage.read_only_error().is_none());

        // 2. Duplicate offline SACL 4663 event within +/- 3s for same (pid, scope) is suppressed,
        //    while `last_security_record_id` cursor still advances!
        let dup_sacl = EnvAccessLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: now + chrono::Duration::milliseconds(400),
            scope: EnvScope::User,
            origin: EnvAccessOrigin::External,
            channel: EnvAccessCaptureChannel::OfflineSacl,
            access_kind: EnvAccessKind::RegistryAudit,
            target_key: "*".to_string(),
            item_count: 1,
            process_id: 4242,
            process_name: "python.exe".to_string(),
            process_path: r"C:\Python312\python.exe".to_string(),
            parent_pid: None,
            parent_name: None,
            hit: true,
            detail: "Event 4663".to_string(),
            is_background_check: false,
            event_record_id: Some(77001),
        };
        assert_eq!(storage.record_env_access_logs(&[dup_sacl]).unwrap(), 0);
        assert_eq!(
            storage.load_env_audit_meta().unwrap().last_security_record_id,
            77001
        );

        // 3. Genuine offline SACL 4663 event (no live ETW counterpart) is recorded once and idempotent on record_id
        let genuine_offline = EnvAccessLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: now - chrono::Duration::seconds(30),
            scope: EnvScope::System,
            origin: EnvAccessOrigin::External,
            channel: EnvAccessCaptureChannel::OfflineSacl,
            access_kind: EnvAccessKind::RegistryAudit,
            target_key: "*".to_string(),
            item_count: 1,
            process_id: 8899,
            process_name: "reg.exe".to_string(),
            process_path: r"C:\Windows\System32\reg.exe".to_string(),
            parent_pid: None,
            parent_name: None,
            hit: true,
            detail: "Event 4663".to_string(),
            is_background_check: false,
            event_record_id: Some(77002),
        };
        assert_eq!(
            storage
                .record_env_access_logs(std::slice::from_ref(&genuine_offline))
                .unwrap(),
            1
        );
        let mut retry_same_rec = genuine_offline.clone();
        retry_same_rec.id = Uuid::new_v4().to_string();
        assert_eq!(storage.record_env_access_logs(&[retry_same_rec]).unwrap(), 0);

        // 4. Background routine check can be filtered out by `include_background_checks = false`
        let bg_self = EnvAccessLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: now + chrono::Duration::seconds(1),
            scope: EnvScope::User,
            origin: EnvAccessOrigin::SelfGui,
            channel: EnvAccessCaptureChannel::SelfHook,
            access_kind: EnvAccessKind::SingleKey,
            target_key: "API_URL".to_string(),
            item_count: 1,
            process_id: 1000,
            process_name: "switchenv.exe".to_string(),
            process_path: r"D:\switchenv.exe".to_string(),
            parent_pid: None,
            parent_name: None,
            hit: true,
            detail: "Routine Conflict Check".to_string(),
            is_background_check: true,
            event_record_id: None,
        };
        assert_eq!(storage.record_env_access_logs(&[bg_self]).unwrap(), 1);

        let visible_folded = storage.list_env_access_logs(100, false).unwrap();
        assert_eq!(visible_folded.len(), 2);
        assert_eq!(visible_folded[0].target_key, "OPENAI_API_KEY");
        let visible_all = storage.list_env_access_logs(100, true).unwrap();
        assert_eq!(visible_all.len(), 3);
        assert_eq!(storage.count_env_access_logs(false).unwrap(), (2, 0));
        assert_eq!(storage.count_env_access_logs(true).unwrap(), (2, 1));

        // 5. Unlock and set max_entries = 200 (clamped minimum), insert 280 rows -> auto-prunes to <= 264 / 200
        let pqc = Arc::new(PqcEnvelopeCrypto::generate_ephemeral().unwrap());
        lockable.unlock(pqc);
        let mut settings = AppSettings::default();
        settings.env_audit_max_entries = 200;
        storage.save_settings(&settings).unwrap();

        let mut batch = Vec::new();
        for i in 0..280 {
            batch.push(EnvAccessLogEntry {
                id: Uuid::new_v4().to_string(),
                timestamp: now + chrono::Duration::seconds(10 + i),
                scope: EnvScope::User,
                origin: EnvAccessOrigin::External,
                channel: EnvAccessCaptureChannel::KernelEtw,
                access_kind: EnvAccessKind::SingleKey,
                target_key: format!("KEY_{}", i),
                item_count: 1,
                process_id: 5000 + (i as u32),
                process_name: "probe.exe".to_string(),
                process_path: r"C:\probe.exe".to_string(),
                parent_pid: None,
                parent_name: None,
                hit: true,
                detail: "0x0".to_string(),
                is_background_check: false,
                event_record_id: None,
            });
        }
        storage.record_env_access_logs(&batch).unwrap();
        let after_prune = storage.list_env_access_logs(1000, true).unwrap();
        assert_eq!(after_prune.len(), 200);
        assert_eq!(after_prune[0].target_key, "KEY_279");
    }

    #[test]
    fn env_audit_meta_migrates_v022_schema_and_syncs_active_profile_keys_without_values() {
        use crate::core::model::{ManagedKeyState, RegistryValue};

        let db_path =
            std::env::temp_dir().join(format!("switchenv_v022_audit_{}.db", Uuid::new_v4()));

        // Simulate a v0.2.2 database with the old 10-column `env_audit_meta` table
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE env_audit_meta (
                     singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                     enabled INTEGER NOT NULL DEFAULT 1,
                     sacl_offline INTEGER NOT NULL DEFAULT 1,
                     fold_self_check INTEGER NOT NULL DEFAULT 1,
                     max_entries INTEGER NOT NULL DEFAULT 5000,
                     last_security_record_id INTEGER NOT NULL DEFAULT 42,
                     sacl_configured_by_app INTEGER NOT NULL DEFAULT 0,
                     prev_audit_registry_flags INTEGER,
                     prev_user_sacl_sddl TEXT,
                     prev_system_sacl_sddl TEXT
                 );
                 INSERT INTO env_audit_meta (singleton, last_security_record_id) VALUES (1, 42);",
            )
            .unwrap();
        }

        let pqc = Arc::new(PqcEnvelopeCrypto::generate_ephemeral().unwrap());
        let storage = Storage::open_path(&db_path, pqc).unwrap();

        let meta = storage.load_env_audit_meta().unwrap();
        assert_eq!(meta.last_security_record_id, 42);
        assert!(meta.filter_enabled);
        assert!(meta.watch_active_profile);
        assert_eq!(meta.watch_rules.len(), 2);
        assert_eq!(meta.watch_rules[0].pattern, "key");
        assert_eq!(meta.watch_rules[1].pattern, "aliyun");
        assert!(meta.active_profile_keys.is_empty());

        // Commit an active profile containing a super-secret value
        let secret_val = "TOP_SECRET_NEVER_IN_AUDIT_META_998877";
        let mut managed = BTreeMap::new();
        managed.insert(
            "CUSTOM_SERVICE_ENDPOINT".to_string(),
            ManagedKeyState {
                key: "Custom_Service_Endpoint".to_string(),
                baseline: BaselineValue::Missing,
                expected: BaselineValue::Present(RegistryValue::new_sz(
                    "Custom_Service_Endpoint",
                    secret_val,
                )),
            },
        );
        let applied = AppliedState {
            profile_id: "p1".to_string(),
            profile_name: "Dev".to_string(),
            revision: 1,
            managed_keys: managed,
            applied_at: Utc::now(),
        };
        let hist = HistoryEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            kind: HistoryActionKind::Apply,
            summary: "Apply Dev".to_string(),
            success: true,
            error_code: None,
            profile_id: Some("p1".to_string()),
            profile_revision: Some(1),
            backup_id: None,
            backup_kind: None,
        };
        storage.commit_switch_tx(Some(&applied), None, &hist).unwrap();

        let meta_after = storage.load_env_audit_meta().unwrap();
        assert_eq!(
            meta_after.active_profile_keys,
            vec!["Custom_Service_Endpoint".to_string()]
        );
        let filter = storage.load_env_watch_filter();
        assert!(filter.matches_key(EnvScope::User, "CUSTOM_SERVICE_ENDPOINT"));

        // Verify raw SQLite `env_audit_meta` contains ONLY the key name and NEVER `secret_val`
        {
            let conn = Connection::open(&db_path).unwrap();
            let raw_keys: String = conn
                .query_row(
                    "SELECT active_profile_keys_json FROM env_audit_meta WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(raw_keys.contains("Custom_Service_Endpoint"));
            assert!(!raw_keys.contains(secret_val));
        }

        // Deactivate -> active_profile_keys cleared
        let hist_off = HistoryEntry {
            id: Uuid::new_v4().to_string(),
            kind: HistoryActionKind::Deactivate,
            ..hist
        };
        storage.commit_switch_tx(None, None, &hist_off).unwrap();
        assert!(storage
            .load_env_audit_meta()
            .unwrap()
            .active_profile_keys
            .is_empty());

        let _ = std::fs::remove_file(&db_path);
    }
}
