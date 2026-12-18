use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use switchenv::core::engine::{
    build_manual_backup_snapshot, can_quick_switch, execute_plan, plan_apply_profile,
    plan_deactivate, plan_restore_env_backup, recover_pending,
    resolve_conflicts_deactivate_keep_external, BroadcastResult, EngineError, EnvStore, PlanResult,
    StateStore,
};
use switchenv::core::model::{
    normalize_key, BackupPayload, BaselineValue, HistoryActionKind, PendingRecovery, RegType,
    RegistryValue, WriteIntent,
};
use switchenv::core::path::{DirInspectError, DriveKind, InspectedDir, PathInspector};
use switchenv::storage::{CryptoProvider, Storage};

// ============================================================================
// In-Memory Test Doubles (with Fault Injection)
// ============================================================================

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
    fail_on_write_key: Mutex<Option<String>>,
}

impl MockEnvStore {
    fn new() -> Self {
        Self {
            user: Mutex::new(BTreeMap::new()),
            system: Mutex::new(BTreeMap::new()),
            fail_on_write_key: Mutex::new(None),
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

    fn fail_writes_to(&self, key: Option<&str>) {
        *self.fail_on_write_key.lock().unwrap() = key.map(normalize_key);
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
        let norm = normalize_key(&val.name);
        if self.fail_on_write_key.lock().unwrap().as_deref() == Some(norm.as_str()) {
            return Err(EngineError::RegistryWrite {
                key: val.name.clone(),
                message: "injected write failure".to_string(),
            });
        }
        self.user.lock().unwrap().insert(norm, val.clone());
        Ok(())
    }

    fn delete_user_value(&self, key: &str) -> Result<(), EngineError> {
        let norm = normalize_key(key);
        if self.fail_on_write_key.lock().unwrap().as_deref() == Some(norm.as_str()) {
            return Err(EngineError::RegistryWrite {
                key: key.to_string(),
                message: "injected delete failure".to_string(),
            });
        }
        self.user.lock().unwrap().remove(&norm);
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
        for v in self.system.lock().unwrap().values() {
            if let Some(s) = v.decode_string() {
                out.insert(v.name.clone(), s);
            }
        }
        for v in self.user.lock().unwrap().values() {
            if let Some(s) = v.decode_string() {
                out.insert(v.name.clone(), s);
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

// ============================================================================
// PRD Acceptance Tests
// ============================================================================

#[test]
fn cross_profile_baseline_preserved_and_restored_on_deactivate() {
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let env = MockEnvStore::new();
    let inspector = MockPathInspector;

    // Initial user env: API_BASE_URL=local, EMPTY_VAR="", EXPAND_VAR=%APPDATA%\tools (REG_EXPAND_SZ)
    env.set_user(RegistryValue::new_sz("API_BASE_URL", "local"));
    env.set_user(RegistryValue::new_sz("EMPTY_VAR", ""));
    env.set_user(RegistryValue::new_with_type(
        "EXPAND_VAR",
        RegType::ExpandSz,
        r"%APPDATA%\tools",
    ));
    env.set_system(RegistryValue::new_sz("JAVA_HOME", r"C:\SystemJDK"));

    let dev = storage
        .create_profile(
            "开发环境",
            "",
            "API_BASE_URL=dev\nDEV_FLAG=1\nJAVA_HOME=D:\\DevJDK\nEMPTY_VAR=nonempty\nEXPAND_VAR=literal",
            vec![r"D:\Tools\jdk-21\bin".to_string()],
        )
        .unwrap();
    let staging = storage
        .create_profile("联调环境", "", "API_BASE_URL=test", Vec::new())
        .unwrap();

    // 1. Apply Dev
    let PlanResult::Ready(plan_dev) =
        plan_apply_profile(&dev, None, &env, &inspector).unwrap()
    else {
        panic!("expected Ready");
    };
    let out1 = execute_plan(
        &plan_dev,
        HistoryActionKind::Apply,
        "apply dev".into(),
        &env,
        &storage,
    )
    .unwrap();
    assert!(out1.error_message.is_none());
    assert_eq!(
        env.read_user_value("API_BASE_URL").unwrap().display(),
        "dev"
    );
    assert_eq!(env.read_user_value("DEV_FLAG").unwrap().display(), "1");
    assert_eq!(
        env.read_user_value("JAVA_HOME").unwrap().display(),
        r"D:\DevJDK"
    );
    // System JAVA_HOME remains untouched
    assert_eq!(
        env.read_system_value("JAVA_HOME").unwrap().display(),
        r"C:\SystemJDK"
    );

    // 2. Switch to Staging -> API_BASE_URL becomes `test`, DEV_FLAG & JAVA_HOME & Path restored!
    let applied_dev = storage.load_applied_state().unwrap().unwrap();
    let PlanResult::Ready(plan_stg) =
        plan_apply_profile(&staging, Some(&applied_dev), &env, &inspector).unwrap()
    else {
        panic!("expected Ready");
    };
    execute_plan(
        &plan_stg,
        HistoryActionKind::Apply,
        "apply staging".into(),
        &env,
        &storage,
    )
    .unwrap();

    assert_eq!(
        env.read_user_value("API_BASE_URL").unwrap().display(),
        "test"
    );
    assert!(env.read_user_value("DEV_FLAG").unwrap().is_missing());
    assert!(env.read_user_value("JAVA_HOME").unwrap().is_missing());
    assert!(env.read_user_value("Path").unwrap().is_missing());
    // EMPTY_VAR restored to empty string (Present, not Missing!)
    match env.read_user_value("EMPTY_VAR").unwrap() {
        BaselineValue::Present(v) => assert_eq!(v.decode_string().as_deref(), Some("")),
        BaselineValue::Missing => panic!("EMPTY_VAR must remain Present empty string"),
    }
    // EXPAND_VAR restored with exact REG_EXPAND_SZ type
    match env.read_user_value("EXPAND_VAR").unwrap() {
        BaselineValue::Present(v) => {
            assert_eq!(v.reg_type, RegType::ExpandSz);
            assert_eq!(v.decode_string().as_deref(), Some(r"%APPDATA%\tools"));
        }
        BaselineValue::Missing => panic!("EXPAND_VAR must be restored"),
    }

    // 3. Deactivate Staging -> API_BASE_URL restored to original `local`!
    let applied_stg = storage.load_applied_state().unwrap().unwrap();
    let PlanResult::Ready(plan_off) = plan_deactivate(&applied_stg, &env).unwrap() else {
        panic!("expected Ready");
    };
    execute_plan(
        &plan_off,
        HistoryActionKind::Deactivate,
        "deactivate".into(),
        &env,
        &storage,
    )
    .unwrap();

    assert_eq!(
        env.read_user_value("API_BASE_URL").unwrap().display(),
        "local"
    );
    assert!(storage.load_applied_state().unwrap().is_none());
}

#[test]
fn external_conflict_detection_and_keep_external_resolution() {
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let env = MockEnvStore::new();
    let inspector = MockPathInspector;

    env.set_user(RegistryValue::new_sz("KEY_A", "orig_a"));
    env.set_user(RegistryValue::new_sz("KEY_B", "orig_b"));

    let p1 = storage
        .create_profile("P1", "", "KEY_A=p1_a\nKEY_B=p1_b", Vec::new())
        .unwrap();
    let p2 = storage
        .create_profile("P2", "", "KEY_A=p2_a", Vec::new())
        .unwrap();

    let PlanResult::Ready(plan1) = plan_apply_profile(&p1, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };
    execute_plan(&plan1, HistoryActionKind::Apply, "p1".into(), &env, &storage).unwrap();

    // External tool modifies KEY_A
    env.set_user(RegistryValue::new_sz("KEY_A", "external_val"));

    // Attempting to switch to P2 must detect conflict on KEY_A
    let applied = storage.load_applied_state().unwrap().unwrap();
    match plan_apply_profile(&p2, Some(&applied), &env, &inspector).unwrap() {
        PlanResult::Conflicts(c) => {
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].key, "KEY_A");
        }
        PlanResult::Ready(_) => panic!("must detect conflict"),
    }

    // Resolve by deactivating & keeping external change: KEY_B restored to orig_b, KEY_A stays external_val
    let res = resolve_conflicts_deactivate_keep_external(&applied, &env, &storage).unwrap();
    assert!(res.applied.is_none());
    assert_eq!(
        env.read_user_value("KEY_A").unwrap().display(),
        "external_val"
    );
    assert_eq!(env.read_user_value("KEY_B").unwrap().display(), "orig_b");
}

#[test]
fn mid_batch_write_failure_rolls_back_previous_keys() {
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let env = MockEnvStore::new();
    let inspector = MockPathInspector;

    env.set_user(RegistryValue::new_sz("AAA", "old_a"));
    env.set_user(RegistryValue::new_sz("BBB", "old_b"));

    let p = storage
        .create_profile("FailTest", "", "AAA=new_a\nBBB=new_b", Vec::new())
        .unwrap();
    let PlanResult::Ready(plan) = plan_apply_profile(&p, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };

    // Inject failure on BBB (2nd key in sorted order)
    env.fail_writes_to(Some("BBB"));
    let out = execute_plan(&plan, HistoryActionKind::Apply, "fail".into(), &env, &storage).unwrap();
    assert!(out.rollback_performed);
    assert!(out.error_message.is_some());
    // AAA must be rolled back to old_a!
    assert_eq!(env.read_user_value("AAA").unwrap().display(), "old_a");
    assert_eq!(env.read_user_value("BBB").unwrap().display(), "old_b");
    assert!(storage.load_pending_recovery().unwrap().is_none());
}

#[test]
fn crash_recovery_preserves_subsequent_external_modification() {
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let env = MockEnvStore::new();

    // Simulate state after crash: KEY1=after1, KEY2=external_after_crash
    env.set_user(RegistryValue::new_sz("KEY1", "after1"));
    env.set_user(RegistryValue::new_sz("KEY2", "external_after_crash"));

    let pending = PendingRecovery {
        id: "rec-1".into(),
        operation: "simulated crash".into(),
        previous_applied: None,
        target_applied: None,
        intents: vec![
            WriteIntent {
                normalized_key: "KEY1".into(),
                display_key: "KEY1".into(),
                before: BaselineValue::Present(RegistryValue::new_sz("KEY1", "before1")),
                after: BaselineValue::Present(RegistryValue::new_sz("KEY1", "after1")),
                attempted: true,
            },
            WriteIntent {
                normalized_key: "KEY2".into(),
                display_key: "KEY2".into(),
                before: BaselineValue::Present(RegistryValue::new_sz("KEY2", "before2")),
                after: BaselineValue::Present(RegistryValue::new_sz("KEY2", "after2")),
                attempted: true,
            },
        ],
        created_at: chrono::Utc::now(),
        last_error: None,
    };

    let outcome = recover_pending(&pending, &env, &storage).unwrap();
    assert!(!outcome.resolved);
    assert_eq!(outcome.conflicts.len(), 1);
    assert_eq!(outcome.conflicts[0].key, "KEY2");
    // KEY1 rolled back, KEY2 preserved!
    assert_eq!(env.read_user_value("KEY1").unwrap().display(), "before1");
    assert_eq!(
        env.read_user_value("KEY2").unwrap().display(),
        "external_after_crash"
    );
}

#[test]
fn stale_preview_and_quick_switch_confirmation_gating() {
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let env = MockEnvStore::new();
    let inspector = MockPathInspector;

    let p = storage
        .create_profile("Quick", "", "FOO=bar", Vec::new())
        .unwrap();

    // First apply -> no saved confirmation yet
    let PlanResult::Ready(plan1) = plan_apply_profile(&p, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };
    assert!(!can_quick_switch(
        &plan1,
        storage.load_confirmation(&p.id).unwrap().as_ref()
    ));

    // Modify FOO externally after preview -> StalePreview!
    env.set_user(RegistryValue::new_sz("FOO", "external"));
    let err = execute_plan(&plan1, HistoryActionKind::Apply, "stale".into(), &env, &storage)
        .unwrap_err();
    assert!(matches!(err, EngineError::StalePreview));

    // Re-plan and execute
    let PlanResult::Ready(plan2) = plan_apply_profile(&p, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };
    execute_plan(&plan2, HistoryActionKind::Apply, "ok".into(), &env, &storage).unwrap();

    // Deactivate then re-plan -> matches saved confirmation -> can_quick_switch == true!
    let applied = storage.load_applied_state().unwrap().unwrap();
    let PlanResult::Ready(off) = plan_deactivate(&applied, &env).unwrap() else {
        panic!("expected Ready");
    };
    execute_plan(&off, HistoryActionKind::Deactivate, "off".into(), &env, &storage).unwrap();

    let PlanResult::Ready(plan3) = plan_apply_profile(&p, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };
    assert!(can_quick_switch(
        &plan3,
        storage.load_confirmation(&p.id).unwrap().as_ref()
    ));

    // Edit profile -> bumps revision -> can_quick_switch == false!
    let p_v2 = storage
        .update_profile_content(
            &p.id,
            "FOO=baz",
            Vec::new(),
            HistoryActionKind::ProfileEdit,
            None,
        )
        .unwrap();
    let PlanResult::Ready(plan4) = plan_apply_profile(&p_v2, None, &env, &inspector).unwrap()
    else {
        panic!("expected Ready");
    };
    assert!(!can_quick_switch(
        &plan4,
        storage.load_confirmation(&p.id).unwrap().as_ref()
    ));
}

#[test]
fn manual_backup_and_history_restore_flow() {
    let storage = Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap();
    let env = MockEnvStore::new();
    let inspector = MockPathInspector;

    let p = storage
        .create_profile("Dev", "", "API=v1", Vec::new())
        .unwrap();
    let PlanResult::Ready(plan1) = plan_apply_profile(&p, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };
    execute_plan(&plan1, HistoryActionKind::Apply, "apply v1".into(), &env, &storage).unwrap();

    // Create manual backup while API=v1
    let applied = storage.load_applied_state().unwrap();
    let snap = build_manual_backup_snapshot(applied.as_ref(), &env).unwrap();
    let entry = storage.save_manual_backup(&snap).unwrap();

    // Update profile to API=v2 and apply
    let p2 = storage
        .update_profile_content(&p.id, "API=v2", Vec::new(), HistoryActionKind::ProfileEdit, None)
        .unwrap();
    let PlanResult::Ready(plan2) =
        plan_apply_profile(&p2, applied.as_ref(), &env, &inspector).unwrap()
    else {
        panic!("expected Ready");
    };
    execute_plan(&plan2, HistoryActionKind::Apply, "apply v2".into(), &env, &storage).unwrap();
    assert_eq!(env.read_user_value("API").unwrap().display(), "v2");

    // Restore manual backup -> API goes back to v1!
    let backup = storage
        .load_backup(entry.backup_id.as_deref().unwrap())
        .unwrap()
        .unwrap();
    let BackupPayload::UserEnvSnapshot { values, .. } = backup else {
        panic!("expected UserEnvSnapshot");
    };
    let applied2 = storage.load_applied_state().unwrap();
    let PlanResult::Ready(restore_plan) =
        plan_restore_env_backup(&values, applied2.as_ref(), &env).unwrap()
    else {
        panic!("expected Ready");
    };
    execute_plan(
        &restore_plan,
        HistoryActionKind::EnvRestore,
        "restore".into(),
        &env,
        &storage,
    )
    .unwrap();
    assert_eq!(env.read_user_value("API").unwrap().display(), "v1");
}

#[cfg(windows)]
#[test]
fn windows_pqc_dpapi_and_isolated_registry_and_50_var_benchmark() {
    use switchenv::platform::windows::{
        read_fresh_user_env_block, DpapiCrypto, WindowsEnvStore, WindowsPathInspector,
    };
    use switchenv::storage::pqc::PqcEnvelopeCrypto;
    use uuid::Uuid;

    // 1. Real Windows DPAPI + NIST FIPS 203 ML-KEM-1024 + AES-256-GCM round-trip & persistence
    let dpapi = Arc::new(DpapiCrypto);
    let temp_key_path = std::env::temp_dir().join(format!("switchenv_pqc_test_{}.key", Uuid::new_v4()));
    let pqc1 = Arc::new(PqcEnvelopeCrypto::load_or_create(&temp_key_path, dpapi.clone()).unwrap());
    let ct = pqc1.encrypt(b"secret-api-token-123").unwrap();
    assert!(PqcEnvelopeCrypto::is_pqc_envelope(&ct));
    assert_ne!(ct, b"secret-api-token-123");

    // Reload keypair from disk (DPAPI-protected) and decrypt
    let pqc2 = Arc::new(PqcEnvelopeCrypto::load_or_create(&temp_key_path, dpapi.clone()).unwrap());
    let pt = pqc2.decrypt(&ct).unwrap();
    assert_eq!(pt, b"secret-api-token-123");

    // Transparent legacy DPAPI fallback works too
    let legacy_ct = dpapi.encrypt(b"legacy-dpapi-value").unwrap();
    assert!(!PqcEnvelopeCrypto::is_pqc_envelope(&legacy_ct));
    assert_eq!(pqc2.decrypt(&legacy_ct).unwrap(), b"legacy-dpapi-value");
    let _ = std::fs::remove_file(&temp_key_path);

    // 2. Real CreateEnvironmentBlock(bInherit=FALSE) returns non-empty env
    let block = read_fresh_user_env_block().unwrap();
    assert!(!block.is_empty());

    // 3. Real Windows isolated HKCU test subkey + 50-variable switch latency benchmark with PQC storage
    let test_subkey = format!("Software\\SwitchEnvTest_{}", Uuid::new_v4());
    let env = WindowsEnvStore::with_custom_user_subkey(&test_subkey);
    let storage = Storage::open_in_memory(pqc2).unwrap();
    let inspector = WindowsPathInspector;

    let mut lines = Vec::new();
    for i in 0..50 {
        lines.push(format!("SWITCHENV_BENCH_{:02}=value_{:02}", i, i));
    }
    let prof = storage
        .create_profile("Bench50", "", &lines.join("\n"), Vec::new())
        .unwrap();

    let start = Instant::now();
    let PlanResult::Ready(plan) = plan_apply_profile(&prof, None, &env, &inspector).unwrap() else {
        panic!("expected Ready");
    };
    let out = execute_plan(
        &plan,
        HistoryActionKind::Apply,
        "bench50".into(),
        &env,
        &storage,
    )
    .unwrap();
    let elapsed = start.elapsed();
    assert!(out.error_message.is_none());
    let limit_ms = if cfg!(debug_assertions) { 3000 } else { 1000 };
    assert!(
        elapsed.as_millis() < limit_ms,
        "50-var switch took {}ms (target < {}ms)",
        elapsed.as_millis(),
        limit_ms
    );

    // Deactivate & clean up test subkey
    let applied = storage.load_applied_state().unwrap().unwrap();
    let PlanResult::Ready(off) = plan_deactivate(&applied, &env).unwrap() else {
        panic!("expected Ready");
    };
    execute_plan(&off, HistoryActionKind::Deactivate, "off".into(), &env, &storage).unwrap();
    assert!(env.list_user_values().unwrap().is_empty());

    // Clean up empty test registry key
    unsafe {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{RegDeleteKeyW, HKEY_CURRENT_USER};
        let wide: Vec<u16> = OsStr::new(&test_subkey)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let _ = RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(wide.as_ptr()));
    }
}

#[cfg(windows)]
#[test]
fn windows_live_kernel_etw_captures_external_process_system_and_user_env_reads() {
    use std::process::Command;
    use std::time::Duration;
    use switchenv::core::model::{AppSettings, EnvAccessCaptureChannel, EnvAccessOrigin, EnvScope};
    use switchenv::platform::env_monitor::EnvAuditMonitor;
    use switchenv::platform::windows::is_process_elevated;

    if !is_process_elevated() {
        // Live Kernel-Registry ETW requires Administrator privileges; skip gracefully if non-elevated.
        return;
    }

    let storage = Arc::new(Storage::open_in_memory(Arc::new(PassthroughCrypto)).unwrap());
    // Enable live ETW only (`env_audit_sacl_offline = false`) so running `cargo test`
    // leaves zero persistent SACL or system audit policy changes on the developer's machine!
    let mut settings = AppSettings::default();
    settings.env_audit_enabled = true;
    settings.env_audit_sacl_offline = false;
    storage.save_settings(&settings).unwrap();

    let mut monitor = EnvAuditMonitor::new();
    monitor.reconfigure(storage.clone(), None);

    // Wait up to 8 seconds for the live ETW consumer thread to report `etw_running == true`
    // (generous margin for parallel debug-mode Argon2id KDF tests saturating CPU cores)
    let wait_start = Instant::now();
    while !monitor.status_snapshot().etw_running && wait_start.elapsed() < Duration::from_secs(8) {
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        monitor.status_snapshot().etw_running,
        "Live Kernel ETW failed to start: {:?}",
        monitor.status_snapshot().etw_error
    );

    // Spawn real external `reg.exe` child processes querying User Env and System Env:
    // - `SWITCHENV_ETW_EXTERNAL_PROBE_KEY` matches default `Contains("key")` rule -> captured!
    // - `ALIYUN_ETW_SYSTEM_PROBE` matches default `Contains("aliyun")` rule -> captured!
    // - `SWITCHENV_ETW_NOISE_IGNORED` matches neither rules nor active profile -> filtered out!
    let user_probe_key = "SWITCHENV_ETW_EXTERNAL_PROBE_KEY";
    let sys_probe_key = "ALIYUN_ETW_SYSTEM_PROBE";
    let sys_noise_key = "SWITCHENV_ETW_NOISE_IGNORED";

    let _ = Command::new("reg.exe")
        .args(["query", r"HKCU\Environment", "/v", user_probe_key])
        .output();

    let _ = Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "/v",
            sys_noise_key,
        ])
        .output();

    let _ = Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "/v",
            sys_probe_key,
        ])
        .output();

    // Poll SQLite (within 4 seconds, accommodating 1s ETW buffer flush + 240ms burst aggregation)
    let poll_start = Instant::now();
    let mut captured_user = false;
    let mut captured_sys = false;
    while poll_start.elapsed() < Duration::from_secs(4) {
        let logs = storage.list_env_access_logs(200, true).unwrap();
        captured_user = logs.iter().any(|e| {
            e.origin == EnvAccessOrigin::External
                && e.channel == EnvAccessCaptureChannel::KernelEtw
                && e.scope == EnvScope::User
                && e.process_name.eq_ignore_ascii_case("reg.exe")
                && e.target_key.eq_ignore_ascii_case(user_probe_key)
        });
        captured_sys = logs.iter().any(|e| {
            e.origin == EnvAccessOrigin::External
                && e.channel == EnvAccessCaptureChannel::KernelEtw
                && e.scope == EnvScope::System
                && e.process_name.eq_ignore_ascii_case("reg.exe")
                && e.target_key.eq_ignore_ascii_case(sys_probe_key)
        });
        if captured_user && captured_sys {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    let final_logs = storage.list_env_access_logs(200, true).unwrap();
    let leaked_noise = final_logs
        .iter()
        .any(|e| e.target_key.eq_ignore_ascii_case(sys_noise_key));

    monitor.stop();

    // Verify rapid consecutive reconfigure -> stop transitions never race or deadlock
    for _ in 0..3 {
        monitor.reconfigure(storage.clone(), None);
        monitor.stop();
    }

    assert!(
        captured_user,
        "Expected live Kernel ETW to capture external reg.exe querying User Env key {}",
        user_probe_key
    );
    assert!(
        captured_sys,
        "Expected live Kernel ETW to capture external reg.exe querying System Env key {}",
        sys_probe_key
    );
    assert!(
        !leaked_noise,
        "Unmatched System Env key {} should have been filtered out by watch rules",
        sys_noise_key
    );
}

#[cfg(windows)]
#[test]
fn worker_auto_locks_master_password_on_windows_session_change() {
    use switchenv::platform::usb::{load_volatile_session_key, DEFAULT_VOLATILE_SESSION_SLOT};
    use switchenv::platform::windows::DpapiCrypto;
    use switchenv::storage::key_guard::{unlock_or_create_dpapi, LockableCrypto};
    use switchenv::worker::{WorkerCommand, WorkerEvent, WorkerHandle};
    use uuid::Uuid;

    let temp_dir = std::env::temp_dir().join(format!("switchenv_autolock_test_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let key_path = temp_dir.join("pqc_master.key");
    let db_path = temp_dir.join("switchenv.db");

    let dpapi: Arc<dyn CryptoProvider> = Arc::new(DpapiCrypto);
    let initial_pqc = unlock_or_create_dpapi(&key_path, dpapi.clone()).unwrap();
    let lockable = Arc::new(LockableCrypto::new_unlocked(Arc::new(initial_pqc)));
    let storage = Arc::new(Storage::open_path(&db_path, lockable.clone()).unwrap());
    let env = Arc::new(MockEnvStore::new());
    let inspector = Arc::new(MockPathInspector);

    let worker = WorkerHandle::spawn(
        storage,
        env,
        inspector,
        key_path,
        dpapi,
        lockable.clone(),
    );

    // 1. In default DPAPI mode, AutoLockOnSessionChange must NOT lock LockableCrypto
    worker.send(WorkerCommand::AutoLockOnSessionChange);
    worker.send(WorkerCommand::RefreshStatus);
    let ev = worker
        .rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("RefreshStatus after DPAPI AutoLockOnSessionChange");
    match ev {
        WorkerEvent::StateUpdated { snapshot, .. } => {
            assert!(!snapshot.is_locked, "DPAPI mode must remain unlocked");
        }
        other => panic!("unexpected event in DPAPI mode: {:?}", other),
    }

    // 2. Switch to Master Password mode -> unlocked & volatile session key cached
    worker.send(WorkerCommand::SwitchToMasterPasswordMode {
        password: "TestMasterPwd#2026".to_string(),
        hint: Some("dev".to_string()),
    });
    let mut configured = false;
    for _ in 0..2 {
        match worker
            .rx
            .recv_timeout(std::time::Duration::from_secs(15))
            .expect("SwitchToMasterPasswordMode event")
        {
            WorkerEvent::MasterPasswordConfigured => configured = true,
            WorkerEvent::StateUpdated { snapshot, .. } => {
                assert!(!snapshot.is_locked);
            }
            other => panic!("unexpected event configuring master password: {:?}", other),
        }
    }
    assert!(configured);
    assert!(!lockable.is_locked());
    assert!(load_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT).is_some());

    // 3. Simulate Windows session lock / sleep / user-switch / sign-out -> immediate memory & volatile cache lock!
    worker.send(WorkerCommand::AutoLockOnSessionChange);
    match worker
        .rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("AutoLockOnSessionChange StateUpdated")
    {
        WorkerEvent::StateUpdated {
            snapshot, notice, ..
        } => {
            assert!(snapshot.is_locked, "Snapshot must transition to locked");
            assert!(
                snapshot.profiles.is_empty(),
                "Locked snapshot must not expose plaintext profiles"
            );
            assert!(notice.is_some());
        }
        other => panic!("expected StateUpdated(locked), got: {:?}", other),
    }
    assert!(
        lockable.is_locked(),
        "LockableCrypto must zeroize in-memory private key immediately"
    );
    assert!(
        load_volatile_session_key(DEFAULT_VOLATILE_SESSION_SLOT).is_none(),
        "VolatileSession registry key must be cleared immediately"
    );

    drop(worker);
    let _ = std::fs::remove_dir_all(&temp_dir);
}
