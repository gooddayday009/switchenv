use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use switchenv::cli::{exit_code, run_cli_with_deps, CliOutput};
use switchenv::core::engine::{BroadcastResult, EngineError, EnvStore};
use switchenv::core::model::{normalize_key, AppSettings, BaselineValue, RegistryValue};
use switchenv::core::path::{DirInspectError, DriveKind, InspectedDir, PathInspector};
use switchenv::i18n::{set_language, Language};
use switchenv::storage::{CryptoProvider, Storage};

struct PassthroughCrypto;
impl CryptoProvider for PassthroughCrypto {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        Ok(plaintext.to_vec())
    }
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        Ok(ciphertext.to_vec())
    }
}

struct MockEnvStore {
    user: Mutex<BTreeMap<String, RegistryValue>>,
    system: Mutex<BTreeMap<String, RegistryValue>>,
}

impl MockEnvStore {
    fn new() -> Self {
        Self {
            user: Mutex::new(BTreeMap::new()),
            system: Mutex::new(BTreeMap::new()),
        }
    }

    fn set_user(&self, val: RegistryValue) {
        self.user
            .lock()
            .unwrap()
            .insert(normalize_key(&val.name), val);
    }

    fn set_system(&self, val: RegistryValue) {
        self.system
            .lock()
            .unwrap()
            .insert(normalize_key(&val.name), val);
    }

    fn get_user_str(&self, key: &str) -> Option<String> {
        self.user
            .lock()
            .unwrap()
            .get(&normalize_key(key))
            .and_then(|v| v.decode_string())
    }
}

impl EnvStore for MockEnvStore {
    fn read_user_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
        let map = self.user.lock().unwrap();
        Ok(map
            .get(&normalize_key(key))
            .cloned()
            .map(BaselineValue::Present)
            .unwrap_or(BaselineValue::Missing))
    }

    fn read_system_value(&self, key: &str) -> Result<BaselineValue, EngineError> {
        let map = self.system.lock().unwrap();
        Ok(map
            .get(&normalize_key(key))
            .cloned()
            .map(BaselineValue::Present)
            .unwrap_or(BaselineValue::Missing))
    }

    fn list_user_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        Ok(self.user.lock().unwrap().clone())
    }

    fn list_system_values(&self) -> Result<BTreeMap<String, RegistryValue>, EngineError> {
        Ok(self.system.lock().unwrap().clone())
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

    fn write_system_value(&self, val: &RegistryValue) -> Result<(), EngineError> {
        self.system
            .lock()
            .unwrap()
            .insert(normalize_key(&val.name), val.clone());
        Ok(())
    }

    fn delete_system_value(&self, key: &str) -> Result<(), EngineError> {
        self.system.lock().unwrap().remove(&normalize_key(key));
        Ok(())
    }

    fn broadcast_setting_change(&self) -> BroadcastResult {
        BroadcastResult::Sent
    }

    fn read_effective_env_block(&self) -> Result<BTreeMap<String, String>, EngineError> {
        let mut out = BTreeMap::new();
        for (k, v) in self.user.lock().unwrap().iter() {
            if let Some(s) = v.decode_string() {
                out.insert(k.clone(), s);
            }
        }
        Ok(out)
    }
}

struct MockPathInspector;
impl PathInspector for MockPathInspector {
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
        if entry.contains('%') || entry.trim().is_empty() {
            None
        } else {
            Some((entry.to_string(), entry.to_ascii_lowercase()))
        }
    }

    fn find_command_in_dir(&self, _dir: &str, _cmd: &str) -> Option<String> {
        None
    }
}

static LANG_TEST_LOCK: Mutex<()> = Mutex::new(());

fn run(storage: &Storage, env: &MockEnvStore, args: &[&str]) -> CliOutput {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    run_cli_with_deps(&owned, storage, env, &MockPathInspector)
}

fn enable_cli(storage: &Storage, enabled: bool) {
    let mut settings = storage.load_settings().unwrap_or_else(|_| AppSettings::default());
    settings.cli_enabled = enabled;
    settings.language = Some(Language::ZhCn);
    storage.save_settings(&settings).unwrap();
}

#[test]
fn cli_respects_settings_toggle() {
    let _lock = LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_language(Language::ZhCn);
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let mut init_settings = AppSettings::default();
    init_settings.language = Some(Language::ZhCn);
    storage.save_settings(&init_settings).unwrap();
    let env = MockEnvStore::new();
    storage
        .create_profile("开发环境", "", "APP_ENV=dev", Vec::new())
        .unwrap();

    // Default settings have cli_enabled = false: help/version work, functional commands blocked.
    assert_eq!(run(&storage, &env, &["--help"]).exit_code, exit_code::OK);
    assert_eq!(run(&storage, &env, &["--version"]).exit_code, exit_code::OK);

    let blocked = run(&storage, &env, &["list"]);
    assert_eq!(blocked.exit_code, exit_code::CONFLICT_OR_BLOCKED);
    assert!(blocked.stderr.contains("未启用"));

    let blocked_json = run(&storage, &env, &["status", "--json"]);
    assert_eq!(blocked_json.exit_code, exit_code::CONFLICT_OR_BLOCKED);
    let v: serde_json::Value = serde_json::from_str(&blocked_json.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["cli_enabled"], false);

    // Turning on the switch in settings allows querying and switching.
    enable_cli(&storage, true);
    assert_eq!(run(&storage, &env, &["list"]).exit_code, exit_code::OK);
    assert_eq!(run(&storage, &env, &["use", "开发环境"]).exit_code, exit_code::OK);

    // Turning it off again blocks subsequent commands.
    enable_cli(&storage, false);
    assert_eq!(
        run(&storage, &env, &["deactivate"]).exit_code,
        exit_code::CONFLICT_OR_BLOCKED
    );
}

#[test]
fn cli_list_switch_status_and_deactivate_never_expose_values() {
    let _lock = LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    enable_cli(&storage, true);
    let env = MockEnvStore::new();
    env.set_user(RegistryValue::new_sz("API_BASE_URL", "http://original-secret"));

    let p_dev = storage
        .create_profile(
            "开发环境",
            "本地调试",
            "API_BASE_URL=http://127.0.0.1:8080/super-secret-token\nAPP_ENV=dev_secret_val",
            Vec::new(),
        )
        .unwrap();
    let p_prod = storage
        .create_profile(
            "生产环境",
            "线上配置",
            "API_BASE_URL=https://api.example.com/prod-secret\nLOG_LEVEL=warn_secret",
            Vec::new(),
        )
        .unwrap();

    // 0. `show` and `info` commands are removed
    assert_eq!(run(&storage, &env, &["show"]).exit_code, exit_code::USAGE);
    assert_eq!(
        run(&storage, &env, &["show", "开发环境"]).exit_code,
        exit_code::USAGE
    );
    assert_eq!(run(&storage, &env, &["info"]).exit_code, exit_code::USAGE);

    // 1. list (text + json)
    let out = run(&storage, &env, &["list"]);
    assert_eq!(out.exit_code, exit_code::OK);
    assert!(out.stdout.contains("开发环境"));
    assert!(out.stdout.contains("生产环境"));
    assert!(out.stdout.contains("未启用任何方案"));
    assert!(!out.stdout.contains("super-secret-token"));

    let out_json = run(&storage, &env, &["ls", "--json"]);
    assert_eq!(out_json.exit_code, exit_code::OK);
    let v: serde_json::Value = serde_json::from_str(&out_json.stdout).unwrap();
    assert_eq!(v["profiles"].as_array().unwrap().len(), 2);
    assert!(v["active_profile_id"].is_null());

    // 2. dry-run switch shows keys only and does not leak values or modify env
    let dry = run(&storage, &env, &["use", "开发环境", "--dry-run"]);
    assert_eq!(dry.exit_code, exit_code::OK);
    assert!(dry.stdout.contains("预览"));
    assert!(dry.stdout.contains("API_BASE_URL"));
    assert!(dry.stdout.contains("APP_ENV"));
    assert!(!dry.stdout.contains("super-secret-token"));
    assert!(!dry.stdout.contains("original-secret"));
    assert!(!dry.stdout.contains("dev_secret_val"));
    assert_eq!(
        env.get_user_str("API_BASE_URL").as_deref(),
        Some("http://original-secret")
    );
    assert_eq!(env.get_user_str("APP_ENV"), None);

    // 3. switch to 开发环境 by name (text output also never leaks values)
    let sw1 = run(&storage, &env, &["use", "开发环境"]);
    assert_eq!(sw1.exit_code, exit_code::OK);
    assert!(sw1.stdout.contains("API_BASE_URL"));
    assert!(!sw1.stdout.contains("super-secret-token"));
    assert!(!sw1.stdout.contains("dev_secret_val"));
    assert_eq!(
        env.get_user_str("API_BASE_URL").as_deref(),
        Some("http://127.0.0.1:8080/super-secret-token")
    );
    assert_eq!(env.get_user_str("APP_ENV").as_deref(), Some("dev_secret_val"));

    // 4. status (text + json) only exposes managed key names, never values
    let st_text = run(&storage, &env, &["status"]);
    assert_eq!(st_text.exit_code, exit_code::OK);
    assert!(st_text.stdout.contains("API_BASE_URL"));
    assert!(st_text.stdout.contains("APP_ENV"));
    assert!(!st_text.stdout.contains("super-secret-token"));
    assert!(!st_text.stdout.contains("original-secret"));
    assert!(!st_text.stdout.contains("dev_secret_val"));

    let st = run(&storage, &env, &["status", "--json"]);
    assert_eq!(st.exit_code, exit_code::OK);
    assert!(!st.stdout.contains("super-secret-token"));
    assert!(!st.stdout.contains("original-secret"));
    let st_v: serde_json::Value = serde_json::from_str(&st.stdout).unwrap();
    assert_eq!(st_v["active"], true);
    assert_eq!(st_v["profile_id"], p_dev.id);
    let managed = st_v["managed_keys"].as_array().unwrap();
    assert_eq!(managed.len(), 2);
    assert!(managed.iter().any(|k| k == "API_BASE_URL"));
    assert!(managed.iter().any(|k| k == "APP_ENV"));

    // 5. idempotent switch to same profile
    let sw_same = run(&storage, &env, &["switch", "开发环境", "--json"]);
    assert_eq!(sw_same.exit_code, exit_code::OK);
    let same_v: serde_json::Value = serde_json::from_str(&sw_same.stdout).unwrap();
    assert_eq!(same_v["changed"], false);

    // 6. switch to 生产环境 by ID prefix (APP_ENV should be removed, API_BASE_URL updated)
    let id_prefix = &p_prod.id[..8];
    let sw2 = run(&storage, &env, &["apply", id_prefix, "--json"]);
    assert_eq!(sw2.exit_code, exit_code::OK);
    assert!(!sw2.stdout.contains("prod-secret"));
    assert!(!sw2.stdout.contains("warn_secret"));
    assert_eq!(
        env.get_user_str("API_BASE_URL").as_deref(),
        Some("https://api.example.com/prod-secret")
    );
    assert_eq!(env.get_user_str("APP_ENV"), None);
    assert_eq!(env.get_user_str("LOG_LEVEL").as_deref(), Some("warn_secret"));

    // 7. deactivate restores original baseline ("http://original-secret") and removes LOG_LEVEL
    let off = run(&storage, &env, &["off"]);
    assert_eq!(off.exit_code, exit_code::OK);
    assert!(!off.stdout.contains("original-secret"));
    assert!(!off.stdout.contains("prod-secret"));
    assert_eq!(
        env.get_user_str("API_BASE_URL").as_deref(),
        Some("http://original-secret")
    );
    assert_eq!(env.get_user_str("LOG_LEVEL"), None);

    let st_after = run(&storage, &env, &["status"]);
    assert_eq!(st_after.exit_code, exit_code::OK);
    assert!(st_after.stdout.contains("未启用任何方案"));
}

#[test]
fn cli_supports_english_language_setting() {
    let _lock = LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let mut settings = AppSettings::default();
    settings.cli_enabled = true;
    settings.language = Some(Language::En);
    storage.save_settings(&settings).unwrap();

    let env = MockEnvStore::new();
    storage
        .create_profile("Development", "Local dev", "API_TOKEN=secret123", Vec::new())
        .unwrap();

    let list = run(&storage, &env, &["list"]);
    assert_eq!(list.exit_code, exit_code::OK);
    assert!(list.stdout.contains("No active profile"));
    assert!(!list.stdout.contains("secret123"));

    let sw = run(&storage, &env, &["use", "Development"]);
    assert_eq!(sw.exit_code, exit_code::OK);
    assert!(sw.stdout.contains("Switched to profile"));
    assert!(sw.stdout.contains("API_TOKEN"));
    assert!(!sw.stdout.contains("secret123"));

    let st = run(&storage, &env, &["status"]);
    assert_eq!(st.exit_code, exit_code::OK);
    assert!(st.stdout.contains("Managed keys"));
    assert!(st.stdout.contains("API_TOKEN"));
    assert!(!st.stdout.contains("secret123"));

    // Reset global language back to ZhCn for parallel test hygiene
    set_language(Language::ZhCn);
}

#[test]
fn cli_detects_external_conflict_and_supports_keep_external() {
    let _lock = LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    enable_cli(&storage, true);
    let env = MockEnvStore::new();
    env.set_user(RegistryValue::new_sz("FOO", "orig_foo_secret"));
    env.set_user(RegistryValue::new_sz("BAR", "orig_bar_secret"));

    storage
        .create_profile("P1", "", "FOO=p1_foo_secret\nBAR=p1_bar_secret", Vec::new())
        .unwrap();
    storage
        .create_profile("P2", "", "FOO=p2_foo_secret", Vec::new())
        .unwrap();

    assert_eq!(run(&storage, &env, &["use", "P1"]).exit_code, exit_code::OK);

    // Simulate external modification to FOO
    env.set_user(RegistryValue::new_sz("FOO", "external_secret_val"));

    // Switching should be blocked with exit_code::CONFLICT_OR_BLOCKED and show key only (no values!)
    let sw = run(&storage, &env, &["use", "P2"]);
    assert_eq!(sw.exit_code, exit_code::CONFLICT_OR_BLOCKED);
    assert!(sw.stderr.contains("FOO"));
    assert!(!sw.stderr.contains("external_secret_val"));
    assert!(!sw.stderr.contains("p1_foo_secret"));
    assert!(!sw.stderr.contains("orig_foo_secret"));

    // Normal deactivate should also be blocked
    let deact = run(&storage, &env, &["deactivate"]);
    assert_eq!(deact.exit_code, exit_code::CONFLICT_OR_BLOCKED);

    // Dry-run keep-external should also only print keys, not values
    let keep_dry = run(&storage, &env, &["deactivate", "--keep-external", "--dry-run"]);
    assert_eq!(keep_dry.exit_code, exit_code::OK);
    assert!(keep_dry.stdout.contains("FOO"));
    assert!(keep_dry.stdout.contains("BAR"));
    assert!(!keep_dry.stdout.contains("external_secret_val"));
    assert!(!keep_dry.stdout.contains("orig_bar_secret"));

    // Deactivate with --keep-external should keep FOO="external_secret_val" and restore BAR="orig_bar_secret"
    let keep = run(&storage, &env, &["deactivate", "--keep-external"]);
    assert_eq!(keep.exit_code, exit_code::OK);
    assert_eq!(
        env.get_user_str("FOO").as_deref(),
        Some("external_secret_val")
    );
    assert_eq!(env.get_user_str("BAR").as_deref(), Some("orig_bar_secret"));
}

#[test]
fn cli_handles_usage_and_lookup_errors() {
    let _lock = LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    enable_cli(&storage, true);
    let env = MockEnvStore::new();

    storage
        .create_profile("Dup", "", "A=1", Vec::new())
        .unwrap();
    storage
        .create_profile("Dup", "", "A=2", Vec::new())
        .unwrap();

    // Unknown command
    let bad = run(&storage, &env, &["unknown-cmd"]);
    assert_eq!(bad.exit_code, exit_code::USAGE);

    // Missing target for switch
    let missing = run(&storage, &env, &["use"]);
    assert_eq!(missing.exit_code, exit_code::USAGE);

    // Nonexistent profile
    let not_found = run(&storage, &env, &["use", "不存在的方案"]);
    assert_eq!(not_found.exit_code, exit_code::ERROR);

    // Ambiguous profile name
    let ambig = run(&storage, &env, &["use", "Dup"]);
    assert_eq!(ambig.exit_code, exit_code::ERROR);
    assert!(ambig.stderr.contains("找到多个匹配"));
}

#[test]
fn settings_are_encrypted_at_rest_and_legacy_plaintext_migrated() {
    use switchenv::storage::pqc::PqcEnvelopeCrypto;

    let tmp_dir = std::env::temp_dir().join(format!(
        "switchenv_settings_enc_test_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("test.db");
    let key_path = tmp_dir.join("pqc_master.key");

    // 1. Seed a legacy database with plaintext `settings(singleton, json)`
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE settings (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 json TEXT NOT NULL
             );
             INSERT INTO settings (singleton, json)
             VALUES (1, '{\"appearance\":\"Dark\",\"close_behavior\":\"Exit\",\"run_as_admin\":false,\"launch_at_startup\":false,\"cli_enabled\":true}');",
        )
        .unwrap();
    }

    // 2. Open with real PQC envelope encryption -> should auto-migrate plaintext to encrypted BLOB
    let pqc = Arc::new(
        PqcEnvelopeCrypto::load_or_create(&key_path, Arc::new(PassthroughCrypto)).unwrap(),
    );
    let storage = Storage::open_path(&db_path, pqc.clone()).unwrap();
    let loaded = storage.load_settings().unwrap();
    assert!(loaded.cli_enabled);
    assert_eq!(
        loaded.appearance,
        switchenv::core::model::AppearanceSetting::Dark
    );

    // 3. Save updated settings and verify raw SQLite column is encrypted ciphertext (not plaintext JSON)
    let mut updated = loaded.clone();
    updated.cli_enabled = false;
    storage.save_settings(&updated).unwrap();
    drop(storage);

    let raw_blob: Vec<u8> = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        // Legacy `json` column must no longer exist
        let mut stmt = conn.prepare("PRAGMA table_info(settings)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert!(cols.iter().any(|c| c == "payload_enc"));
        assert!(!cols.iter().any(|c| c == "json"));

        conn.query_row(
            "SELECT payload_enc FROM settings WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };

    // Must not contain plaintext JSON key names
    let raw_lossy = String::from_utf8_lossy(&raw_blob);
    assert!(!raw_lossy.contains("cli_enabled"));
    assert!(!raw_lossy.contains("appearance"));

    // 4. Tampering with encrypted settings blob must fail decryption
    {
        let mut tampered = raw_blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE settings SET payload_enc = ?1 WHERE singleton = 1",
            rusqlite::params![tampered],
        )
        .unwrap();
    }
    let storage2 = Storage::open_path(&db_path, pqc).unwrap();
    assert!(storage2.load_settings().is_err());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn cli_records_self_read_audit_logs_without_leaking_secret_values() {
    let _lock = LANG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_language(Language::ZhCn);
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    enable_cli(&storage, true);

    let env = MockEnvStore::new();
    env.set_user(RegistryValue::new_sz(
        "SECRET_TOKEN_KEY",
        "TOP_SECRET_VALUE_999",
    ));
    env.set_user(RegistryValue::new_sz(
        "ALIYUN_ACCESS_ID",
        "ALIYUN_SECRET_VAL_777",
    ));
    env.set_system(RegistryValue::new_sz(
        "JAVA_HOME",
        r"C:\Java\SystemJdk_SecretPath",
    ));

    storage
        .create_profile(
            "联调方案",
            "",
            "SECRET_TOKEN_KEY=NEW_SECRET_VAL_888\nALIYUN_ACCESS_ID=NEW_ALIYUN_666\nJAVA_HOME=C:\\Java\\UserJdk",
            Vec::new(),
        )
        .unwrap();

    // 1. Before profile is applied (`--dry-run`), default rules monitor `key` and `aliyun`
    //    while filtering out unwatched `JAVA_HOME`.
    let out = run(&storage, &env, &["use", "联调方案", "--dry-run"]);
    assert_eq!(out.exit_code, exit_code::OK);

    let logs = storage.list_env_access_logs(50, true).unwrap();
    assert!(
        !logs.is_empty(),
        "CLI dry-run switch should record matching self-read audit entries"
    );
    assert!(logs
        .iter()
        .all(|e| e.origin == switchenv::core::model::EnvAccessOrigin::SelfCli));
    assert!(logs
        .iter()
        .any(|e| e.scope == switchenv::core::model::EnvScope::User
            && e.target_key.contains("SECRET_TOKEN_KEY")
            && e.target_key.contains("ALIYUN_ACCESS_ID")));
    assert!(
        !logs.iter().any(|e| e.target_key.contains("JAVA_HOME")),
        "Unwatched key JAVA_HOME must be filtered out before the profile is enabled"
    );

    // 2. Apply `联调方案`: since `env_audit_watch_active_profile` defaults to true,
    //    `JAVA_HOME` is now part of the active profile and MUST be monitored!
    storage.clear_env_access_logs().unwrap();
    let sw = run(&storage, &env, &["use", "联调方案"]);
    assert_eq!(sw.exit_code, exit_code::OK);
    storage.clear_env_access_logs().unwrap();

    let st = run(&storage, &env, &["status"]);
    assert_eq!(st.exit_code, exit_code::OK);
    let logs_active = storage.list_env_access_logs(50, true).unwrap();
    assert!(
        logs_active
            .iter()
            .any(|e| e.target_key.contains("JAVA_HOME")),
        "Active profile key JAVA_HOME must be monitored when watch_active_profile is ON"
    );

    // 3. Turn off `env_audit_watch_active_profile`: `JAVA_HOME` is filtered out again,
    //    while `SECRET_TOKEN_KEY` and `ALIYUN_ACCESS_ID` still match built-in rules.
    let mut s_no_prof = storage.load_settings().unwrap();
    s_no_prof.env_audit_watch_active_profile = false;
    storage.save_settings(&s_no_prof).unwrap();
    storage.clear_env_access_logs().unwrap();

    let st2 = run(&storage, &env, &["status"]);
    assert_eq!(st2.exit_code, exit_code::OK);
    let logs_no_prof = storage.list_env_access_logs(50, true).unwrap();
    assert!(logs_no_prof
        .iter()
        .any(|e| e.target_key.contains("SECRET_TOKEN_KEY")
            && e.target_key.contains("ALIYUN_ACCESS_ID")));
    assert!(
        !logs_no_prof
            .iter()
            .any(|e| e.target_key.contains("JAVA_HOME")),
        "JAVA_HOME must stop being monitored when watch_active_profile is turned OFF"
    );

    // Secret values must NEVER appear anywhere in any audit log field!
    for entry in logs.iter().chain(logs_active.iter()).chain(logs_no_prof.iter()) {
        let serialized = serde_json::to_string(entry).unwrap();
        assert!(!serialized.contains("TOP_SECRET_VALUE_999"));
        assert!(!serialized.contains("ALIYUN_SECRET_VAL_777"));
        assert!(!serialized.contains("NEW_SECRET_VAL_888"));
        assert!(!serialized.contains("NEW_ALIYUN_666"));
        assert!(!serialized.contains("SystemJdk_SecretPath"));
    }
}
