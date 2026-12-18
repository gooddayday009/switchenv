use crate::core::model::{AppSettings, AppearanceSetting, Profile};
use crate::i18n::{tr, Language};
use crate::storage::pqc::PqcEnvelopeCrypto;
use crate::storage::CryptoProvider;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Magic prefix for v2 multi-mode key guard envelopes stored in `pqc_master.key`.
pub const KEY_GUARD_MAGIC: &[u8; 8] = b"SWPQCGD2";
/// Magic prefix for cross-computer transfer bundles (`.swenvkey`).
pub const TRANSFER_BUNDLE_MAGIC: &[u8; 8] = b"SWENVXFR";
/// Transfer bundle format version.
const TRANSFER_BUNDLE_VERSION: u8 = 0x01;
/// Default config filename placed alongside `pqc_master.key`.
pub const KEY_GUARD_CONFIG_FILENAME: &str = "key_guard.json";

const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;
const LOCAL_SECRET_LEN: usize = 32;
pub const USB_SECRET_LEN: usize = 32;
const RECOVERY_SECRET_LEN: usize = 15; // 120-bit entropy -> 24 base32 chars (6 x 4)

/// Unambiguous 32-character alphabet for emergency recovery codes (`I`, `O`, `0`, `1` omitted).
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const MASTER_PWD_SESSION_INFO: &[u8] = b"SwitchEnv-MasterPwd-Session-v1";
const MASTER_PWD_WRAP_INFO: &[u8] = b"SwitchEnv-MasterPwd-Wrap-v1";
const USB_2SKD_WRAP_INFO: &[u8] = b"SwitchEnv-USB-2SKD-Wrap-v1";
const USB_RECOVERY_WRAP_INFO: &[u8] = b"SwitchEnv-USB-Recovery-Wrap-v1";
const TRANSFER_STANDALONE_WRAP_INFO: &[u8] = b"SwitchEnv-Transfer-Standalone-v1";
const TRANSFER_USB_BOUND_WRAP_INFO: &[u8] = b"SwitchEnv-Transfer-USB-Bound-v1";

const LOCKED_ERR_ZH: &str = "主密钥当前处于锁定状态，请先解锁后再访问加密数据";
const LOCKED_ERR_EN: &str =
    "Master key is currently locked. Please unlock it before accessing encrypted data.";

#[inline]
fn locked_crypto_error() -> String {
    tr(LOCKED_ERR_ZH, LOCKED_ERR_EN).to_string()
}

/// Returns `true` if `err` was produced because `LockableCrypto` is currently locked.
pub fn is_locked_crypto_error(err: &str) -> bool {
    err.contains(LOCKED_ERR_ZH) || err.contains(LOCKED_ERR_EN)
}

// ============================================================================
// 1. Dynamic Lock / Unlock CryptoProvider (`LockableCrypto`)
// ============================================================================

/// Dynamically lockable wrapper around `PqcEnvelopeCrypto`.
///
/// Allows `Storage` to stay mounted across runtime lock/unlock cycles without
/// reopening SQLite or re-encrypting `switchenv.db`.
pub struct LockableCrypto {
    inner: RwLock<Option<Arc<PqcEnvelopeCrypto>>>,
}

impl LockableCrypto {
    pub fn new_unlocked(pqc: Arc<PqcEnvelopeCrypto>) -> Self {
        Self {
            inner: RwLock::new(Some(pqc)),
        }
    }

    pub fn new_locked() -> Self {
        Self {
            inner: RwLock::new(None),
        }
    }

    pub fn is_locked(&self) -> bool {
        self.inner.read().unwrap().is_none()
    }

    /// Immediately release the in-memory `PqcEnvelopeCrypto` reference.
    pub fn lock(&self) {
        *self.inner.write().unwrap() = None;
    }

    /// Install an unlocked `PqcEnvelopeCrypto` instance.
    pub fn unlock(&self, pqc: Arc<PqcEnvelopeCrypto>) {
        *self.inner.write().unwrap() = Some(pqc);
    }

    /// Export raw `"SWPQCKEY" || ek || dk` bytes wrapped in `Zeroizing` when unlocked.
    pub fn export_keypair_bytes(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let guard = self.inner.read().unwrap();
        let pqc = guard.as_ref().ok_or_else(locked_crypto_error)?;
        Ok(pqc.to_keypair_bytes())
    }
}

impl CryptoProvider for LockableCrypto {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let guard = self.inner.read().unwrap();
        let pqc = guard.as_ref().ok_or_else(locked_crypto_error)?;
        pqc.encrypt(plaintext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let guard = self.inner.read().unwrap();
        let pqc = guard.as_ref().ok_or_else(locked_crypto_error)?;
        pqc.decrypt(ciphertext)
    }
}

// ============================================================================
// 2. Protection Modes, Startup Metadata & Argon2id Parameters
// ============================================================================

/// Three independent at-rest protection modes for the ML-KEM-1024 master keypair.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub enum KeyProtectionMode {
    /// Default single-machine protection via current-user Windows DPAPI (v1 compatible).
    #[default]
    Dpapi,
    /// Master password + local DPAPI secret (`s_local`) with Argon2id + HKDF-SHA3-256.
    MasterPassword {
        hint: Option<String>,
    },
    /// 2SKD hardware-bound mode: local DPAPI secret (`s_local`) + USB hidden volume secret (`s_usb`),
    /// paired with a 120-bit emergency recovery code slot.
    UsbHiddenVolume {
        key_id: String,
        device_label: Option<String>,
    },
}

impl KeyProtectionMode {
    pub fn is_dpapi(&self) -> bool {
        matches!(self, KeyProtectionMode::Dpapi)
    }

    pub fn is_master_password(&self) -> bool {
        matches!(self, KeyProtectionMode::MasterPassword { .. })
    }

    pub fn is_usb_hidden_volume(&self) -> bool {
        matches!(self, KeyProtectionMode::UsbHiddenVolume { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            KeyProtectionMode::Dpapi => tr("Windows 系统凭据（DPAPI）", "Windows Credentials (DPAPI)"),
            KeyProtectionMode::MasterPassword { .. } => tr("主密码保护", "Master Password"),
            KeyProtectionMode::UsbHiddenVolume { .. } => {
                tr("U 盘隐藏分区密钥", "USB Hidden Volume Key")
            }
        }
    }
}

/// Non-sensitive UI & startup preferences stored in plaintext inside `key_guard.json`
/// so the window theme, language, and UAC auto-elevation work before `switchenv.db` is unlocked.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct BootstrapUiPrefs {
    #[serde(default)]
    pub language: Option<Language>,
    #[serde(default)]
    pub appearance: AppearanceSetting,
    #[serde(default)]
    pub run_as_admin: bool,
}

impl BootstrapUiPrefs {
    pub fn from_app_settings(settings: &AppSettings) -> Self {
        Self {
            language: settings.language,
            appearance: settings.appearance,
            run_as_admin: settings.run_as_admin,
        }
    }
}

/// Persistent configuration saved in `key_guard.json`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KeyGuardConfig {
    pub version: u32,
    pub mode: KeyProtectionMode,
    #[serde(default)]
    pub ui_prefs: BootstrapUiPrefs,
    pub updated_at: DateTime<Utc>,
}

impl Default for KeyGuardConfig {
    fn default() -> Self {
        Self {
            version: 2,
            mode: KeyProtectionMode::Dpapi,
            ui_prefs: BootstrapUiPrefs::default(),
            updated_at: Utc::now(),
        }
    }
}

/// Argon2id cost parameters stored inside envelopes so verification automatically matches creation.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (production: 65536 = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost / passes (production: 3).
    pub t_cost: u32,
    /// Parallelism lanes (production: 4).
    pub p_cost: u32,
}

impl Argon2Params {
    /// Production parameters: `m = 65536` (64 MiB), `t = 3`, `p = 4`.
    pub const fn production() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }

    /// Fast parameters for unit and integration tests (`m = 1024` KiB, `t = 1`, `p = 1`).
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn validate(self) -> Result<(), String> {
        if !(64..=1_048_576).contains(&self.m_cost_kib)
            || !(1..=32).contains(&self.t_cost)
            || !(1..=64).contains(&self.p_cost)
        {
            return Err(tr(
                "密钥文件中的 Argon2id 参数超出安全范围",
                "Argon2id parameters in key file are out of allowed bounds",
            )
            .to_string());
        }
        Ok(())
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::production()
    }
}

/// Default path for `%LOCALAPPDATA%\SwitchEnv\key_guard.json`.
pub fn default_key_guard_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| tr("无法获取 LOCALAPPDATA 目录", "Cannot locate LOCALAPPDATA directory").to_string())?;
    let dir = base.join("SwitchEnv");
    std::fs::create_dir_all(&dir).map_err(|e| {
        format!(
            "{}: {}",
            tr("创建密钥配置目录失败", "Failed to create key config directory"),
            e
        )
    })?;
    Ok(dir.join(KEY_GUARD_CONFIG_FILENAME))
}

/// Derive the companion `key_guard.json` path for a given `pqc_master.key` path.
pub fn guard_path_for_key_path(key_path: &Path) -> PathBuf {
    let is_standard_name = key_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("pqc_master.key"))
        .unwrap_or(false);
    if is_standard_name {
        key_path.with_file_name(KEY_GUARD_CONFIG_FILENAME)
    } else {
        PathBuf::from(format!("{}.guard.json", key_path.display()))
    }
}

/// Inspect `pqc_master.key` directly to determine its actual protection mode.
/// Returns `Ok(None)` if `key_path` does not exist yet.
pub fn inspect_key_file_mode(key_path: &Path) -> Result<Option<KeyProtectionMode>, String> {
    if !key_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(key_path).map_err(|e| {
        format!(
            "{}: {}",
            tr("读取主密钥文件失败", "Failed to read master key file"),
            e
        )
    })?;
    if raw.starts_with(KEY_GUARD_MAGIC) {
        let env: KeyGuardEnvelopeV2 = serde_json::from_slice(&raw[KEY_GUARD_MAGIC.len()..])
            .map_err(|e| {
                format!(
                    "{}: {}",
                    tr("解析 SWPQCGD2 主密钥信封失败", "Failed to parse SWPQCGD2 master key envelope"),
                    e
                )
            })?;
        match env {
            KeyGuardEnvelopeV2::MasterPassword { hint, .. } => {
                Ok(Some(KeyProtectionMode::MasterPassword { hint }))
            }
            KeyGuardEnvelopeV2::UsbHiddenVolume {
                key_id,
                device_label,
                ..
            } => Ok(Some(KeyProtectionMode::UsbHiddenVolume {
                key_id: normalize_usb_key_id(&key_id),
                device_label,
            })),
        }
    } else {
        Ok(Some(KeyProtectionMode::Dpapi))
    }
}

/// Load `KeyGuardConfig` from `guard_path`, returning defaults when absent.
pub fn load_key_guard_config(guard_path: &Path) -> Result<KeyGuardConfig, String> {
    if !guard_path.exists() {
        return Ok(KeyGuardConfig::default());
    }
    let bytes = std::fs::read(guard_path).map_err(|e| {
        format!(
            "{}: {}",
            tr("读取 key_guard.json 失败", "Failed to read key_guard.json"),
            e
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "{}: {}",
            tr("解析 key_guard.json 失败", "Failed to parse key_guard.json"),
            e
        )
    })
}

/// Load `KeyGuardConfig` associated with `key_path`, reconciling `mode` against the actual
/// `pqc_master.key` header if `key_path` exists on disk (ensuring crash-consistent mode detection).
pub fn load_key_guard_config_for_key(key_path: &Path) -> Result<KeyGuardConfig, String> {
    let guard_path = guard_path_for_key_path(key_path);
    let mut cfg = load_key_guard_config(&guard_path).unwrap_or_default();
    if let Some(actual_mode) = inspect_key_file_mode(key_path)? {
        cfg.mode = actual_mode;
    }
    Ok(cfg)
}

/// Atomically persist `KeyGuardConfig` to `guard_path`.
pub fn save_key_guard_config(guard_path: &Path, cfg: &KeyGuardConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| {
        format!(
            "{}: {}",
            tr("序列化 key_guard.json 失败", "Failed to serialize key_guard.json"),
            e
        )
    })?;
    atomic_write_file(guard_path, &bytes)
}

/// Update `BootstrapUiPrefs` in the companion `key_guard.json` for `key_path` without touching keys.
pub fn save_bootstrap_ui_prefs_for_key(
    key_path: &Path,
    ui_prefs: BootstrapUiPrefs,
) -> Result<KeyGuardConfig, String> {
    let guard_path = guard_path_for_key_path(key_path);
    let mut cfg = load_key_guard_config_for_key(key_path)?;
    cfg.ui_prefs = ui_prefs;
    cfg.updated_at = Utc::now();
    save_key_guard_config(&guard_path, &cfg)?;
    Ok(cfg)
}

// ============================================================================
// 3. Key ID & 120-bit Emergency Recovery Code Utilities
// ============================================================================

/// Normalize an 8-hex USB `key_id` by stripping hyphens/spaces and uppercasing (`"8f3a-c91e"` -> `"8F3AC91E"`).
pub fn normalize_usb_key_id(id: &str) -> String {
    id.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Format an 8-hex USB `key_id` for human display (`"8F3AC91E"` -> `"8F3A-C91E"`).
pub fn format_usb_key_id(id: &str) -> String {
    let norm = normalize_usb_key_id(id);
    if norm.len() == 8 {
        format!("{}-{}", &norm[..4], &norm[4..])
    } else {
        norm
    }
}

/// Compare two USB `key_id` strings ignoring hyphens, whitespace, and ASCII case.
pub fn usb_key_id_matches(a: &str, b: &str) -> bool {
    let na = normalize_usb_key_id(a);
    let nb = normalize_usb_key_id(b);
    !na.is_empty() && na == nb
}

fn validate_normalized_key_id(norm: &str) -> Result<(), String> {
    if norm.len() != 8 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(tr(
            "U 盘密钥 ID 格式无效（需为 8 位十六进制字符，如 8F3A-C91E）",
            "Invalid USB key ID format (expected 8 hex characters, e.g. 8F3A-C91E)",
        )
        .to_string());
    }
    Ok(())
}

/// Generate a random 8-character uppercase hexadecimal USB `key_id` (e.g. `"8F3AC91E"`).
pub fn generate_usb_key_id() -> Result<String, String> {
    let mut raw = [0u8; 4];
    fill_random(&mut raw)?;
    Ok(hex_encode(&raw).to_ascii_uppercase())
}

/// Generate a fresh `(key_id, s_usb)` pair for two-phase USB hidden volume provisioning.
pub fn generate_usb_key_material() -> Result<(String, Zeroizing<[u8; USB_SECRET_LEN]>), String> {
    let key_id = generate_usb_key_id()?;
    let mut s_usb = Zeroizing::new([0u8; USB_SECRET_LEN]);
    fill_random(&mut *s_usb)?;
    Ok((key_id, s_usb))
}

/// Encode 15 random bytes (120 bits) into `SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
fn encode_recovery_code(bytes: &[u8; RECOVERY_SECRET_LEN]) -> Zeroizing<String> {
    let mut chars = Zeroizing::new(vec![0u8; 24]);
    for (chunk_idx, chunk) in bytes.chunks_exact(5).enumerate() {
        let v: u64 = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);
        for i in 0..8 {
            let shift = (7 - i) * 5;
            let idx = ((v >> shift) & 0x1F) as usize;
            chars[chunk_idx * 8 + i] = RECOVERY_ALPHABET[idx];
        }
    }

    let mut formatted = String::with_capacity(35);
    formatted.push_str("SWENV");
    for group in chars.chunks_exact(4) {
        formatted.push('-');
        for &b in group {
            formatted.push(b as char);
        }
    }
    Zeroizing::new(formatted)
}

/// Parse `SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (case-insensitive, hyphens/spaces optional)
/// back into the 15-byte (120-bit) raw recovery secret.
pub fn parse_recovery_code(code: &str) -> Result<Zeroizing<[u8; RECOVERY_SECRET_LEN]>, String> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        code.chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );

    let body = if cleaned.len() == 29 && cleaned.starts_with("SWENV") {
        &cleaned[5..]
    } else if cleaned.len() == 24 {
        &cleaned[..]
    } else {
        return Err(tr(
            "应急恢复码长度或前缀无效（格式应为 SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX）",
            "Invalid recovery code format (expected SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX)",
        )
        .to_string());
    };

    let mut indices = Zeroizing::new([0u8; 24]);
    for (i, byte) in body.bytes().enumerate() {
        let pos = RECOVERY_ALPHABET
            .iter()
            .position(|&c| c == byte)
            .ok_or_else(|| {
                tr(
                    "应急恢复码包含无效字符（请检查是否误输入了 0/O 或 1/I）",
                    "Recovery code contains invalid characters (check for 0/O or 1/I)",
                )
                .to_string()
            })?;
        indices[i] = pos as u8;
    }

    let mut out = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
    for chunk_idx in 0..3 {
        let mut v: u64 = 0;
        for i in 0..8 {
            v = (v << 5) | (indices[chunk_idx * 8 + i] as u64);
        }
        out[chunk_idx * 5] = ((v >> 32) & 0xFF) as u8;
        out[chunk_idx * 5 + 1] = ((v >> 24) & 0xFF) as u8;
        out[chunk_idx * 5 + 2] = ((v >> 16) & 0xFF) as u8;
        out[chunk_idx * 5 + 3] = ((v >> 8) & 0xFF) as u8;
        out[chunk_idx * 5 + 4] = (v & 0xFF) as u8;
    }
    Ok(out)
}

// ============================================================================
// 4. `SWPQCGD2` On-Disk Envelope & Mode Setup / Switching / Unlocking
// ============================================================================

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind")]
enum KeyGuardEnvelopeV2 {
    MasterPassword {
        version: u32,
        hint: Option<String>,
        argon2_params: Argon2Params,
        argon2_salt_hex: String,
        hkdf_salt_hex: String,
        s_local_dpapi_hex: String,
        nonce_hex: String,
        wrapped_keypair_hex: String,
    },
    UsbHiddenVolume {
        version: u32,
        key_id: String,
        device_label: Option<String>,
        hkdf_salt_hex: String,
        s_local_dpapi_hex: String,
        primary_nonce_hex: String,
        primary_wrapped_keypair_hex: String,
        recovery_nonce_hex: String,
        recovery_wrapped_keypair_hex: String,
    },
}

fn build_master_pwd_aad(
    params: Argon2Params,
    argon2_salt: &[u8],
    hkdf_salt: &[u8],
    s_local_dpapi: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + s_local_dpapi.len());
    aad.extend_from_slice(KEY_GUARD_MAGIC);
    aad.extend_from_slice(b"|MasterPassword|v2|");
    aad.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&params.t_cost.to_le_bytes());
    aad.extend_from_slice(&params.p_cost.to_le_bytes());
    aad.extend_from_slice(argon2_salt);
    aad.extend_from_slice(hkdf_salt);
    aad.extend_from_slice(&(s_local_dpapi.len() as u32).to_le_bytes());
    aad.extend_from_slice(s_local_dpapi);
    aad
}

fn build_usb_slot_aad(
    slot_tag: &[u8],
    normalized_key_id: &str,
    hkdf_salt: &[u8],
    s_local_dpapi: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + normalized_key_id.len() + s_local_dpapi.len());
    aad.extend_from_slice(KEY_GUARD_MAGIC);
    aad.extend_from_slice(b"|UsbHiddenVolume|v2|");
    aad.extend_from_slice(slot_tag);
    aad.push(b'|');
    aad.extend_from_slice(normalized_key_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(hkdf_salt);
    aad.extend_from_slice(&(s_local_dpapi.len() as u32).to_le_bytes());
    aad.extend_from_slice(s_local_dpapi);
    aad
}

/// Output returned when configuring or switching to `MasterPassword` mode.
pub struct MasterPasswordSetupOutput {
    pub pqc: PqcEnvelopeCrypto,
    pub session_key: Zeroizing<[u8; 32]>,
    pub config: KeyGuardConfig,
}

/// Specification for USB hidden volume secret binding when configuring `UsbHiddenVolume` mode.
pub enum UsbKeyBinding<'a> {
    /// Generate a brand-new 8-hex `key_id` and 32-byte random `s_usb`.
    GenerateNew,
    /// Bind an existing `(key_id, s_usb)` already provisioned on a USB hidden volume.
    BindExisting {
        key_id: &'a str,
        usb_secret: &'a [u8],
    },
}

/// Output returned when configuring or switching to `UsbHiddenVolume` mode.
pub struct UsbModeSetupOutput {
    pub pqc: PqcEnvelopeCrypto,
    /// Normalized 8-character uppercase hex key ID (e.g. `"8F3AC91E"`).
    pub key_id: String,
    /// Raw 32-byte `s_usb` secret stored on the USB hidden volume.
    pub usb_secret: Zeroizing<[u8; USB_SECRET_LEN]>,
    /// One-time emergency recovery code (`SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
    pub recovery_code: Zeroizing<String>,
    pub config: KeyGuardConfig,
}

impl UsbModeSetupOutput {
    pub fn formatted_key_id(&self) -> String {
        format_usb_key_id(&self.key_id)
    }
}

/// Resolve `existing_keypair_bytes` (validating format) or generate a fresh ML-KEM-1024 keypair.
fn resolve_or_generate_keypair(
    existing_keypair_bytes: Option<&[u8]>,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<(PqcEnvelopeCrypto, Zeroizing<Vec<u8>>), String> {
    match existing_keypair_bytes {
        Some(bytes) => {
            let pqc = PqcEnvelopeCrypto::from_keypair_bytes(bytes, Some(dpapi))?;
            let owned = Zeroizing::new(bytes.to_vec());
            Ok((pqc, owned))
        }
        None => {
            let ephemeral = PqcEnvelopeCrypto::generate_ephemeral()?;
            let bytes = ephemeral.to_keypair_bytes();
            let pqc = PqcEnvelopeCrypto::from_keypair_bytes(&bytes, Some(dpapi))?;
            Ok((pqc, bytes))
        }
    }
}

fn commit_mode_files(
    key_path: &Path,
    key_file_bytes: &[u8],
    mode: KeyProtectionMode,
    ui_prefs_override: Option<BootstrapUiPrefs>,
) -> Result<KeyGuardConfig, String> {
    let guard_path = guard_path_for_key_path(key_path);
    let existing_cfg = load_key_guard_config(&guard_path).unwrap_or_default();
    let cfg = KeyGuardConfig {
        version: 2,
        mode,
        ui_prefs: ui_prefs_override.unwrap_or(existing_cfg.ui_prefs),
        updated_at: Utc::now(),
    };
    // Atomically replace `pqc_master.key` first, then `key_guard.json`.
    atomic_write_file(key_path, key_file_bytes)?;
    save_key_guard_config(&guard_path, &cfg)?;
    Ok(cfg)
}

/// Unlock or create a `Dpapi`-mode `pqc_master.key` (compatible with legacy v1 `SWPQCKEY` files).
/// Refuses to overwrite or misparse if `key_path` is protected by `SWPQCGD2` (MasterPassword / USB).
pub fn unlock_or_create_dpapi(
    key_path: &Path,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<PqcEnvelopeCrypto, String> {
    if let Some(mode) = inspect_key_file_mode(key_path)? {
        if !mode.is_dpapi() {
            return Err(tr(
                "主密钥文件受主密码或 U 盘密钥保护，不能按单机 DPAPI 模式直接解锁",
                "Master key file is protected by Master Password or USB key and cannot be unlocked via plain DPAPI",
            )
            .to_string());
        }
    }
    PqcEnvelopeCrypto::load_or_create(key_path, dpapi)
}

/// Initialize or atomically switch `pqc_master.key` + `key_guard.json` to `Dpapi` mode
/// without re-encrypting `switchenv.db`.
pub fn configure_dpapi_mode(
    key_path: &Path,
    existing_keypair_bytes: Option<&[u8]>,
    ui_prefs: Option<BootstrapUiPrefs>,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<(PqcEnvelopeCrypto, KeyGuardConfig), String> {
    let (pqc, keypair_bytes) = resolve_or_generate_keypair(existing_keypair_bytes, dpapi.clone())?;
    let encrypted = dpapi.encrypt(&keypair_bytes).map_err(|e| {
        format!(
            "{}: {}",
            tr("使用 DPAPI 封装主密钥失败", "Failed to wrap master key with DPAPI"),
            e
        )
    })?;
    let cfg = commit_mode_files(key_path, &encrypted, KeyProtectionMode::Dpapi, ui_prefs)?;
    Ok((pqc, cfg))
}

/// Initialize or atomically switch `pqc_master.key` + `key_guard.json` to `MasterPassword` mode
/// using production Argon2id parameters (`m = 64 MiB, t = 3, p = 4`).
pub fn configure_master_password_mode(
    key_path: &Path,
    existing_keypair_bytes: Option<&[u8]>,
    password: &str,
    hint: Option<String>,
    ui_prefs: Option<BootstrapUiPrefs>,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<MasterPasswordSetupOutput, String> {
    configure_master_password_mode_with_params(
        key_path,
        existing_keypair_bytes,
        password,
        hint,
        ui_prefs,
        dpapi,
        Argon2Params::production(),
    )
}

/// Initialize or atomically switch to `MasterPassword` mode with explicit `Argon2Params`.
pub fn configure_master_password_mode_with_params(
    key_path: &Path,
    existing_keypair_bytes: Option<&[u8]>,
    password: &str,
    hint: Option<String>,
    ui_prefs: Option<BootstrapUiPrefs>,
    dpapi: Arc<dyn CryptoProvider>,
    params: Argon2Params,
) -> Result<MasterPasswordSetupOutput, String> {
    if password.is_empty() {
        return Err(tr("主密码不能为空", "Master password cannot be empty").to_string());
    }
    params.validate()?;

    let (pqc, keypair_bytes) = resolve_or_generate_keypair(existing_keypair_bytes, dpapi.clone())?;

    let mut s_local = Zeroizing::new([0u8; LOCAL_SECRET_LEN]);
    fill_random(&mut *s_local)?;
    let s_local_dpapi = dpapi.encrypt(&*s_local).map_err(|e| {
        format!(
            "{}: {}",
            tr("保护本地随机因子失败", "Failed to protect local secret factor"),
            e
        )
    })?;

    let mut argon2_salt = [0u8; SALT_LEN];
    fill_random(&mut argon2_salt)?;
    let mut hkdf_salt = [0u8; SALT_LEN];
    fill_random(&mut hkdf_salt)?;

    let pwd_key = derive_argon2id_key(password.as_bytes(), &argon2_salt, params)?;

    let mut session_ikm = Zeroizing::new(Vec::with_capacity(LOCAL_SECRET_LEN + 32));
    session_ikm.extend_from_slice(&*s_local);
    session_ikm.extend_from_slice(&*pwd_key);

    let session_key = derive_hkdf_sha3_256(&hkdf_salt, &session_ikm, MASTER_PWD_SESSION_INFO)?;
    let wrap_key = derive_hkdf_sha3_256(&hkdf_salt, &*session_key, MASTER_PWD_WRAP_INFO)?;

    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let aad = build_master_pwd_aad(params, &argon2_salt, &hkdf_salt, &s_local_dpapi);
    let wrapped_keypair = aes_gcm_encrypt(&*wrap_key, &nonce, &keypair_bytes, &aad)?;

    let clean_hint = hint
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());

    let envelope = KeyGuardEnvelopeV2::MasterPassword {
        version: 2,
        hint: clean_hint.clone(),
        argon2_params: params,
        argon2_salt_hex: hex_encode(&argon2_salt),
        hkdf_salt_hex: hex_encode(&hkdf_salt),
        s_local_dpapi_hex: hex_encode(&s_local_dpapi),
        nonce_hex: hex_encode(&nonce),
        wrapped_keypair_hex: hex_encode(&wrapped_keypair),
    };
    let file_bytes = serialize_guard_envelope(&envelope)?;
    let cfg = commit_mode_files(
        key_path,
        &file_bytes,
        KeyProtectionMode::MasterPassword { hint: clean_hint },
        ui_prefs,
    )?;

    Ok(MasterPasswordSetupOutput {
        pqc,
        session_key,
        config: cfg,
    })
}

/// Unlock a `MasterPassword`-protected `pqc_master.key`, returning the reconstructed
/// `PqcEnvelopeCrypto` together with the 32-byte `session_key` for volatile logon session caching.
pub fn unlock_with_master_password(
    key_path: &Path,
    password: &str,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<(PqcEnvelopeCrypto, Zeroizing<[u8; 32]>), String> {
    if password.is_empty() {
        return Err(tr("请输入主密码", "Please enter the master password").to_string());
    }
    let env = read_guard_envelope(key_path)?;
    let KeyGuardEnvelopeV2::MasterPassword {
        argon2_params,
        argon2_salt_hex,
        hkdf_salt_hex,
        s_local_dpapi_hex,
        nonce_hex,
        wrapped_keypair_hex,
        ..
    } = env
    else {
        return Err(tr(
            "当前密钥文件不是主密码保护模式",
            "Current key file is not in Master Password mode",
        )
        .to_string());
    };

    argon2_params.validate()?;
    let argon2_salt = hex_decode_exact::<SALT_LEN>(&argon2_salt_hex, "argon2_salt")?;
    let hkdf_salt = hex_decode_exact::<SALT_LEN>(&hkdf_salt_hex, "hkdf_salt")?;
    let s_local_dpapi = hex_decode(&s_local_dpapi_hex, "s_local_dpapi")?;
    let nonce = hex_decode_exact::<NONCE_LEN>(&nonce_hex, "nonce")?;
    let wrapped_keypair = hex_decode(&wrapped_keypair_hex, "wrapped_keypair")?;

    let s_local = decrypt_local_secret(&s_local_dpapi, dpapi.as_ref())?;
    let pwd_key = derive_argon2id_key(password.as_bytes(), &argon2_salt, argon2_params)?;

    let mut session_ikm = Zeroizing::new(Vec::with_capacity(LOCAL_SECRET_LEN + 32));
    session_ikm.extend_from_slice(&*s_local);
    session_ikm.extend_from_slice(&*pwd_key);

    let session_key = derive_hkdf_sha3_256(&hkdf_salt, &session_ikm, MASTER_PWD_SESSION_INFO)?;
    let wrap_key = derive_hkdf_sha3_256(&hkdf_salt, &*session_key, MASTER_PWD_WRAP_INFO)?;

    let aad = build_master_pwd_aad(argon2_params, &argon2_salt, &hkdf_salt, &s_local_dpapi);
    let plain_keypair = aes_gcm_decrypt(&*wrap_key, &nonce, &wrapped_keypair, &aad).map_err(|_| {
        tr(
            "主密码错误或密钥文件已损坏",
            "Incorrect master password or corrupted key file",
        )
        .to_string()
    })?;

    let pqc = PqcEnvelopeCrypto::from_keypair_bytes(&plain_keypair, Some(dpapi))?;
    Ok((pqc, session_key))
}

/// Fast silent unlock within the same Windows logon session using the cached 32-byte `session_key`.
pub fn unlock_with_session_key(
    key_path: &Path,
    session_key: &[u8; 32],
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<PqcEnvelopeCrypto, String> {
    let env = read_guard_envelope(key_path)?;
    let KeyGuardEnvelopeV2::MasterPassword {
        argon2_params,
        argon2_salt_hex,
        hkdf_salt_hex,
        s_local_dpapi_hex,
        nonce_hex,
        wrapped_keypair_hex,
        ..
    } = env
    else {
        return Err(tr(
            "当前密钥文件不是主密码保护模式",
            "Current key file is not in Master Password mode",
        )
        .to_string());
    };

    argon2_params.validate()?;
    let argon2_salt = hex_decode_exact::<SALT_LEN>(&argon2_salt_hex, "argon2_salt")?;
    let hkdf_salt = hex_decode_exact::<SALT_LEN>(&hkdf_salt_hex, "hkdf_salt")?;
    let s_local_dpapi = hex_decode(&s_local_dpapi_hex, "s_local_dpapi")?;
    let nonce = hex_decode_exact::<NONCE_LEN>(&nonce_hex, "nonce")?;
    let wrapped_keypair = hex_decode(&wrapped_keypair_hex, "wrapped_keypair")?;

    // Verify current-user DPAPI binding remains valid before unwrapping with session_key.
    let _s_local = decrypt_local_secret(&s_local_dpapi, dpapi.as_ref())?;

    let wrap_key = derive_hkdf_sha3_256(&hkdf_salt, session_key, MASTER_PWD_WRAP_INFO)?;
    let aad = build_master_pwd_aad(argon2_params, &argon2_salt, &hkdf_salt, &s_local_dpapi);
    let plain_keypair = aes_gcm_decrypt(&*wrap_key, &nonce, &wrapped_keypair, &aad).map_err(|_| {
        tr(
            "登录会话密钥已失效，请重新输入主密码",
            "Logon session key is invalid or expired. Please re-enter master password.",
        )
        .to_string()
    })?;

    PqcEnvelopeCrypto::from_keypair_bytes(&plain_keypair, Some(dpapi))
}

/// Initialize or atomically switch `pqc_master.key` + `key_guard.json` to `UsbHiddenVolume` mode
/// (2SKD `s_local || s_usb` primary slot + 120-bit `SWENV-...` emergency recovery slot).
pub fn configure_usb_hidden_volume_mode(
    key_path: &Path,
    existing_keypair_bytes: Option<&[u8]>,
    binding: UsbKeyBinding<'_>,
    device_label: Option<String>,
    ui_prefs: Option<BootstrapUiPrefs>,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<UsbModeSetupOutput, String> {
    let (key_id, s_usb) = match binding {
        UsbKeyBinding::GenerateNew => generate_usb_key_material()?,
        UsbKeyBinding::BindExisting { key_id, usb_secret } => {
            let norm = normalize_usb_key_id(key_id);
            validate_normalized_key_id(&norm)?;
            if usb_secret.len() != USB_SECRET_LEN {
                return Err(tr(
                    "U 盘密钥槽长度异常（必须为 32 字节）",
                    "Invalid USB key secret length (must be 32 bytes)",
                )
                .to_string());
            }
            let mut arr = Zeroizing::new([0u8; USB_SECRET_LEN]);
            arr.copy_from_slice(usb_secret);
            (norm, arr)
        }
    };

    let (pqc, keypair_bytes) = resolve_or_generate_keypair(existing_keypair_bytes, dpapi.clone())?;

    let mut s_local = Zeroizing::new([0u8; LOCAL_SECRET_LEN]);
    fill_random(&mut *s_local)?;
    let s_local_dpapi = dpapi.encrypt(&*s_local).map_err(|e| {
        format!(
            "{}: {}",
            tr("保护本地随机因子失败", "Failed to protect local secret factor"),
            e
        )
    })?;

    let mut hkdf_salt = [0u8; SALT_LEN];
    fill_random(&mut hkdf_salt)?;

    // Slot 1: Primary 2SKD (`s_local || s_usb`)
    let mut primary_ikm = Zeroizing::new(Vec::with_capacity(LOCAL_SECRET_LEN + USB_SECRET_LEN));
    primary_ikm.extend_from_slice(&*s_local);
    primary_ikm.extend_from_slice(&*s_usb);
    let primary_wrap_key = derive_hkdf_sha3_256(&hkdf_salt, &primary_ikm, USB_2SKD_WRAP_INFO)?;

    let mut primary_nonce = [0u8; NONCE_LEN];
    fill_random(&mut primary_nonce)?;
    let primary_aad = build_usb_slot_aad(b"Primary", &key_id, &hkdf_salt, &s_local_dpapi);
    let primary_wrapped =
        aes_gcm_encrypt(&*primary_wrap_key, &primary_nonce, &keypair_bytes, &primary_aad)?;

    // Slot 2: Emergency Recovery Code (`s_local || recovery_bytes`, 120-bit uniform entropy)
    let mut recovery_bytes = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
    fill_random(&mut *recovery_bytes)?;
    let recovery_code = encode_recovery_code(&recovery_bytes);

    let mut recovery_ikm =
        Zeroizing::new(Vec::with_capacity(LOCAL_SECRET_LEN + RECOVERY_SECRET_LEN));
    recovery_ikm.extend_from_slice(&*s_local);
    recovery_ikm.extend_from_slice(&*recovery_bytes);
    let recovery_wrap_key =
        derive_hkdf_sha3_256(&hkdf_salt, &recovery_ikm, USB_RECOVERY_WRAP_INFO)?;

    let mut recovery_nonce = [0u8; NONCE_LEN];
    fill_random(&mut recovery_nonce)?;
    let recovery_aad = build_usb_slot_aad(b"Recovery", &key_id, &hkdf_salt, &s_local_dpapi);
    let recovery_wrapped = aes_gcm_encrypt(
        &*recovery_wrap_key,
        &recovery_nonce,
        &keypair_bytes,
        &recovery_aad,
    )?;

    let clean_label = device_label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty());

    let envelope = KeyGuardEnvelopeV2::UsbHiddenVolume {
        version: 2,
        key_id: key_id.clone(),
        device_label: clean_label.clone(),
        hkdf_salt_hex: hex_encode(&hkdf_salt),
        s_local_dpapi_hex: hex_encode(&s_local_dpapi),
        primary_nonce_hex: hex_encode(&primary_nonce),
        primary_wrapped_keypair_hex: hex_encode(&primary_wrapped),
        recovery_nonce_hex: hex_encode(&recovery_nonce),
        recovery_wrapped_keypair_hex: hex_encode(&recovery_wrapped),
    };
    let file_bytes = serialize_guard_envelope(&envelope)?;
    let cfg = commit_mode_files(
        key_path,
        &file_bytes,
        KeyProtectionMode::UsbHiddenVolume {
            key_id: key_id.clone(),
            device_label: clean_label,
        },
        ui_prefs,
    )?;

    Ok(UsbModeSetupOutput {
        pqc,
        key_id,
        usb_secret: s_usb,
        recovery_code,
        config: cfg,
    })
}

/// Unlock a `UsbHiddenVolume`-protected `pqc_master.key` using the 32-byte `usb_secret` read from USB.
pub fn unlock_with_usb_secret(
    key_path: &Path,
    usb_secret: &[u8],
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<PqcEnvelopeCrypto, String> {
    if usb_secret.len() != USB_SECRET_LEN {
        return Err(tr(
            "U 盘密钥长度异常（必须为 32 字节）",
            "Invalid USB key secret length (must be 32 bytes)",
        )
        .to_string());
    }
    let env = read_guard_envelope(key_path)?;
    let KeyGuardEnvelopeV2::UsbHiddenVolume {
        key_id,
        hkdf_salt_hex,
        s_local_dpapi_hex,
        primary_nonce_hex,
        primary_wrapped_keypair_hex,
        ..
    } = env
    else {
        return Err(tr(
            "当前密钥文件不是 U 盘隐藏分区保护模式",
            "Current key file is not in USB Hidden Volume mode",
        )
        .to_string());
    };

    let norm_id = normalize_usb_key_id(&key_id);
    validate_normalized_key_id(&norm_id)?;
    let hkdf_salt = hex_decode_exact::<SALT_LEN>(&hkdf_salt_hex, "hkdf_salt")?;
    let s_local_dpapi = hex_decode(&s_local_dpapi_hex, "s_local_dpapi")?;
    let primary_nonce = hex_decode_exact::<NONCE_LEN>(&primary_nonce_hex, "primary_nonce")?;
    let primary_wrapped = hex_decode(&primary_wrapped_keypair_hex, "primary_wrapped_keypair")?;

    let s_local = decrypt_local_secret(&s_local_dpapi, dpapi.as_ref())?;

    let mut primary_ikm = Zeroizing::new(Vec::with_capacity(LOCAL_SECRET_LEN + USB_SECRET_LEN));
    primary_ikm.extend_from_slice(&*s_local);
    primary_ikm.extend_from_slice(usb_secret);
    let primary_wrap_key = derive_hkdf_sha3_256(&hkdf_salt, &primary_ikm, USB_2SKD_WRAP_INFO)?;

    let primary_aad = build_usb_slot_aad(b"Primary", &norm_id, &hkdf_salt, &s_local_dpapi);
    let plain_keypair =
        aes_gcm_decrypt(&*primary_wrap_key, &primary_nonce, &primary_wrapped, &primary_aad)
            .map_err(|_| {
                tr(
                    "U 盘密钥不匹配或本地密钥文件已损坏",
                    "USB key secret does not match or local key file is corrupted",
                )
                .to_string()
            })?;

    PqcEnvelopeCrypto::from_keypair_bytes(&plain_keypair, Some(dpapi))
}

/// Unlock a `UsbHiddenVolume`-protected `pqc_master.key` using the emergency recovery code
/// (`SWENV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
pub fn unlock_with_recovery_code(
    key_path: &Path,
    recovery_code: &str,
    dpapi: Arc<dyn CryptoProvider>,
) -> Result<PqcEnvelopeCrypto, String> {
    let recovery_bytes = parse_recovery_code(recovery_code)?;
    let env = read_guard_envelope(key_path)?;
    let KeyGuardEnvelopeV2::UsbHiddenVolume {
        key_id,
        hkdf_salt_hex,
        s_local_dpapi_hex,
        recovery_nonce_hex,
        recovery_wrapped_keypair_hex,
        ..
    } = env
    else {
        return Err(tr(
            "当前密钥文件不是 U 盘隐藏分区保护模式",
            "Current key file is not in USB Hidden Volume mode",
        )
        .to_string());
    };

    let norm_id = normalize_usb_key_id(&key_id);
    validate_normalized_key_id(&norm_id)?;
    let hkdf_salt = hex_decode_exact::<SALT_LEN>(&hkdf_salt_hex, "hkdf_salt")?;
    let s_local_dpapi = hex_decode(&s_local_dpapi_hex, "s_local_dpapi")?;
    let recovery_nonce = hex_decode_exact::<NONCE_LEN>(&recovery_nonce_hex, "recovery_nonce")?;
    let recovery_wrapped =
        hex_decode(&recovery_wrapped_keypair_hex, "recovery_wrapped_keypair")?;

    let s_local = decrypt_local_secret(&s_local_dpapi, dpapi.as_ref())?;

    let mut recovery_ikm =
        Zeroizing::new(Vec::with_capacity(LOCAL_SECRET_LEN + RECOVERY_SECRET_LEN));
    recovery_ikm.extend_from_slice(&*s_local);
    recovery_ikm.extend_from_slice(&*recovery_bytes);
    let recovery_wrap_key =
        derive_hkdf_sha3_256(&hkdf_salt, &recovery_ikm, USB_RECOVERY_WRAP_INFO)?;

    let recovery_aad = build_usb_slot_aad(b"Recovery", &norm_id, &hkdf_salt, &s_local_dpapi);
    let plain_keypair = aes_gcm_decrypt(
        &*recovery_wrap_key,
        &recovery_nonce,
        &recovery_wrapped,
        &recovery_aad,
    )
    .map_err(|_| {
        tr(
            "应急恢复码错误或本地密钥文件已损坏",
            "Incorrect emergency recovery code or corrupted local key file",
        )
        .to_string()
    })?;

    PqcEnvelopeCrypto::from_keypair_bytes(&plain_keypair, Some(dpapi))
}

// ============================================================================
// 5. Cross-Computer Key & Profile Export / Import (`TransferBundle`, `SWENVXFR`)
// ============================================================================

/// Public unencrypted metadata inspected from a `SWENVXFR` transfer bundle without a passphrase.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TransferBundleMeta {
    pub requires_usb_secret: bool,
    pub has_profiles: bool,
    pub profile_count: usize,
    pub created_at: DateTime<Utc>,
}

/// Decrypted contents of a `SWENVXFR` transfer bundle.
pub struct OpenedTransferBundle {
    pub meta: TransferBundleMeta,
    pub keypair_bytes: Zeroizing<Vec<u8>>,
    pub profiles_snapshot: Option<Vec<Profile>>,
}

impl OpenedTransferBundle {
    /// Reconstruct `PqcEnvelopeCrypto` directly from the imported keypair bytes.
    pub fn to_pqc(
        &self,
        legacy_fallback: Option<Arc<dyn CryptoProvider>>,
    ) -> Result<PqcEnvelopeCrypto, String> {
        PqcEnvelopeCrypto::from_keypair_bytes(&self.keypair_bytes, legacy_fallback)
    }
}

#[derive(Serialize, Deserialize)]
struct TransferBundleWireHeader {
    requires_usb_secret: bool,
    has_profiles: bool,
    profile_count: usize,
    created_at: DateTime<Utc>,
    argon2_params: Argon2Params,
    argon2_salt_hex: String,
    hkdf_salt_hex: String,
    nonce_hex: String,
}

#[derive(Serialize, Deserialize)]
struct TransferBundleSecretPayload {
    keypair_hex: String,
    profiles_snapshot: Option<Vec<Profile>>,
}

/// Create an encrypted cross-computer `SWENVXFR` transfer bundle using production Argon2id parameters.
///
/// - When `usb_secret_binding` is `None`: creates a standalone `.swenvkey` bundle protected by `passphrase`.
/// - When `usb_secret_binding` is `Some(s_usb)`: cryptographically binds the bundle to both `passphrase`
///   and the USB hidden volume's `s_usb` via `Argon2id` + `HKDF-SHA3-256`.
pub fn create_transfer_bundle(
    keypair_bytes: &[u8],
    passphrase: &str,
    usb_secret_binding: Option<&[u8]>,
    profiles_snapshot: Option<Vec<Profile>>,
) -> Result<Vec<u8>, String> {
    create_transfer_bundle_with_params(
        keypair_bytes,
        passphrase,
        usb_secret_binding,
        profiles_snapshot,
        Argon2Params::production(),
    )
}

/// Create an encrypted `SWENVXFR` transfer bundle with explicit `Argon2Params`.
pub fn create_transfer_bundle_with_params(
    keypair_bytes: &[u8],
    passphrase: &str,
    usb_secret_binding: Option<&[u8]>,
    profiles_snapshot: Option<Vec<Profile>>,
    params: Argon2Params,
) -> Result<Vec<u8>, String> {
    if passphrase.is_empty() {
        return Err(tr(
            "迁移包加密口令不能为空",
            "Transfer bundle passphrase cannot be empty",
        )
        .to_string());
    }
    params.validate()?;
    // Validate keypair integrity before exporting.
    let _ = PqcEnvelopeCrypto::from_keypair_bytes(keypair_bytes, None)?;

    if let Some(usb_sec) = usb_secret_binding {
        if usb_sec.is_empty() {
            return Err(tr(
                "绑定的 U 盘密钥不能为空",
                "Bound USB secret cannot be empty",
            )
            .to_string());
        }
    }

    let mut argon2_salt = [0u8; SALT_LEN];
    fill_random(&mut argon2_salt)?;
    let mut hkdf_salt = [0u8; SALT_LEN];
    fill_random(&mut hkdf_salt)?;
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;

    let wrap_key =
        derive_transfer_wrap_key(passphrase, &argon2_salt, &hkdf_salt, usb_secret_binding, params)?;

    let has_profiles = profiles_snapshot.is_some();
    let profile_count = profiles_snapshot.as_ref().map(|v| v.len()).unwrap_or(0);

    let header = TransferBundleWireHeader {
        requires_usb_secret: usb_secret_binding.is_some(),
        has_profiles,
        profile_count,
        created_at: Utc::now(),
        argon2_params: params,
        argon2_salt_hex: hex_encode(&argon2_salt),
        hkdf_salt_hex: hex_encode(&hkdf_salt),
        nonce_hex: hex_encode(&nonce),
    };
    let header_json = serde_json::to_vec(&header).map_err(|e| {
        format!(
            "{}: {}",
            tr("序列化迁移包头部失败", "Failed to serialize transfer bundle header"),
            e
        )
    })?;
    let header_len = u32::try_from(header_json.len())
        .map_err(|_| tr("迁移包头部过大", "Transfer bundle header too large").to_string())?;

    let mut prefix_aad = Vec::with_capacity(8 + 1 + 4 + header_json.len());
    prefix_aad.extend_from_slice(TRANSFER_BUNDLE_MAGIC);
    prefix_aad.push(TRANSFER_BUNDLE_VERSION);
    prefix_aad.extend_from_slice(&header_len.to_le_bytes());
    prefix_aad.extend_from_slice(&header_json);

    let mut payload = TransferBundleSecretPayload {
        keypair_hex: hex_encode(keypair_bytes),
        profiles_snapshot,
    };
    let plain_json = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| {
        payload.keypair_hex.zeroize();
        format!(
            "{}: {}",
            tr("序列化迁移包载荷失败", "Failed to serialize transfer bundle payload"),
            e
        )
    })?);
    payload.keypair_hex.zeroize();

    let ciphertext = aes_gcm_encrypt(&*wrap_key, &nonce, &plain_json, &prefix_aad)?;

    let mut out = Vec::with_capacity(prefix_aad.len() + ciphertext.len());
    out.extend_from_slice(&prefix_aad);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn parse_transfer_wire<'a>(
    bytes: &'a [u8],
) -> Result<(TransferBundleWireHeader, &'a [u8], &'a [u8]), String> {
    const FIXED_PREFIX: usize = 8 + 1 + 4;
    const MAX_HEADER_LEN: usize = 256 * 1024;

    if bytes.len() < FIXED_PREFIX || &bytes[..8] != TRANSFER_BUNDLE_MAGIC {
        return Err(tr(
            "无效的密钥迁移包格式（缺少 SWENVXFR 文件头）",
            "Invalid transfer bundle format (missing SWENVXFR magic header)",
        )
        .to_string());
    }
    if bytes[8] != TRANSFER_BUNDLE_VERSION {
        return Err(tr(
            "不支持的迁移包版本，请升级 SwitchEnv",
            "Unsupported transfer bundle version. Please update SwitchEnv.",
        )
        .to_string());
    }
    let header_len = u32::from_le_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]) as usize;
    if header_len == 0 || header_len > MAX_HEADER_LEN || bytes.len() < FIXED_PREFIX + header_len + 16
    {
        return Err(tr(
            "迁移包文件不完整或已损坏",
            "Transfer bundle file is truncated or corrupted",
        )
        .to_string());
    }
    let aad_end = FIXED_PREFIX + header_len;
    let header: TransferBundleWireHeader =
        serde_json::from_slice(&bytes[FIXED_PREFIX..aad_end]).map_err(|e| {
            format!(
                "{}: {}",
                tr("解析迁移包元数据失败", "Failed to parse transfer bundle metadata"),
                e
            )
        })?;
    Ok((header, &bytes[..aad_end], &bytes[aad_end..]))
}

/// Inspect metadata of a `SWENVXFR` transfer bundle without requiring the passphrase.
pub fn inspect_transfer_bundle(bytes: &[u8]) -> Result<TransferBundleMeta, String> {
    let (header, _, _) = parse_transfer_wire(bytes)?;
    Ok(TransferBundleMeta {
        requires_usb_secret: header.requires_usb_secret,
        has_profiles: header.has_profiles,
        profile_count: header.profile_count,
        created_at: header.created_at,
    })
}

/// Decrypt and verify a `SWENVXFR` transfer bundle.
pub fn open_transfer_bundle(
    bytes: &[u8],
    passphrase: &str,
    usb_secret_binding: Option<&[u8]>,
) -> Result<OpenedTransferBundle, String> {
    if passphrase.is_empty() {
        return Err(tr(
            "请输入迁移包解密口令",
            "Please enter the transfer bundle passphrase",
        )
        .to_string());
    }
    let (header, aad, ciphertext) = parse_transfer_wire(bytes)?;
    header.argon2_params.validate()?;

    if header.requires_usb_secret && usb_secret_binding.is_none() {
        return Err(tr(
            "该迁移包已绑定 U 盘隐藏分区密钥，请插入对应 U 盘后再导入",
            "This transfer bundle is bound to a USB hidden volume key. Insert the matching USB drive to import.",
        )
        .to_string());
    }
    if !header.requires_usb_secret && usb_secret_binding.is_some() {
        return Err(tr(
            "该迁移包为独立导出文件，未绑定 U 盘密钥",
            "This transfer bundle is standalone and not bound to a USB secret",
        )
        .to_string());
    }

    let argon2_salt = hex_decode_exact::<SALT_LEN>(&header.argon2_salt_hex, "argon2_salt")?;
    let hkdf_salt = hex_decode_exact::<SALT_LEN>(&header.hkdf_salt_hex, "hkdf_salt")?;
    let nonce = hex_decode_exact::<NONCE_LEN>(&header.nonce_hex, "nonce")?;

    let wrap_key = derive_transfer_wrap_key(
        passphrase,
        &argon2_salt,
        &hkdf_salt,
        usb_secret_binding,
        header.argon2_params,
    )?;

    let plain = aes_gcm_decrypt(&*wrap_key, &nonce, ciphertext, aad).map_err(|_| {
        if header.requires_usb_secret {
            tr(
                "迁移口令错误、U 盘密钥不匹配或迁移包已损坏",
                "Incorrect passphrase, mismatched USB key, or corrupted transfer bundle",
            )
            .to_string()
        } else {
            tr(
                "迁移口令错误或迁移包已损坏",
                "Incorrect passphrase or corrupted transfer bundle",
            )
            .to_string()
        }
    })?;

    let mut payload: TransferBundleSecretPayload = serde_json::from_slice(&plain).map_err(|e| {
        format!(
            "{}: {}",
            tr("解析迁移包内容失败", "Failed to parse transfer bundle payload"),
            e
        )
    })?;

    let keypair_raw = Zeroizing::new(hex_decode(&payload.keypair_hex, "keypair").map_err(|e| {
        payload.keypair_hex.zeroize();
        e
    })?);
    payload.keypair_hex.zeroize();

    // Validate ML-KEM-1024 keypair structure & lengths.
    let _ = PqcEnvelopeCrypto::from_keypair_bytes(&keypair_raw, None)?;

    let actual_has_profiles = payload.profiles_snapshot.is_some();
    let actual_count = payload
        .profiles_snapshot
        .as_ref()
        .map(|v| v.len())
        .unwrap_or(0);
    if actual_has_profiles != header.has_profiles || actual_count != header.profile_count {
        return Err(tr(
            "迁移包元数据与载荷不一致",
            "Transfer bundle metadata does not match decrypted payload",
        )
        .to_string());
    }

    Ok(OpenedTransferBundle {
        meta: TransferBundleMeta {
            requires_usb_secret: header.requires_usb_secret,
            has_profiles: header.has_profiles,
            profile_count: header.profile_count,
            created_at: header.created_at,
        },
        keypair_bytes: keypair_raw,
        profiles_snapshot: payload.profiles_snapshot,
    })
}

fn derive_transfer_wrap_key(
    passphrase: &str,
    argon2_salt: &[u8],
    hkdf_salt: &[u8],
    usb_secret_binding: Option<&[u8]>,
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let pwd_key = derive_argon2id_key(passphrase.as_bytes(), argon2_salt, params)?;
    match usb_secret_binding {
        Some(usb_sec) => {
            let mut ikm = Zeroizing::new(Vec::with_capacity(32 + usb_sec.len()));
            ikm.extend_from_slice(&*pwd_key);
            ikm.extend_from_slice(usb_sec);
            derive_hkdf_sha3_256(hkdf_salt, &ikm, TRANSFER_USB_BOUND_WRAP_INFO)
        }
        None => derive_hkdf_sha3_256(hkdf_salt, &*pwd_key, TRANSFER_STANDALONE_WRAP_INFO),
    }
}

// ============================================================================
// Internal Cryptographic & File I/O Primitives
// ============================================================================

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| {
        format!(
            "{}: {}",
            tr("操作系统随机数生成失败", "OS random number generator failed"),
            e
        )
    })
}

fn derive_argon2id_key(
    secret: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, String> {
    params.validate()?;
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| format!("Argon2id 参数无效：{}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, &mut *out)
        .map_err(|e| format!("Argon2id 密钥派生失败：{}", e))?;
    Ok(out)
}

fn derive_hkdf_sha3_256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let hk = Hkdf::<Sha3_256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *okm)
        .map_err(|e| format!("HKDF-SHA3-256 密钥派生失败：{:?}", e))?;
    Ok(okm)
}

fn aes_gcm_encrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("初始化 AES-256-GCM 失败：{:?}", e))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| format!("AES-256-GCM 加密失败：{:?}", e))
}

fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("初始化 AES-256-GCM 失败：{:?}", e))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "AEAD authentication failed".to_string())
}

fn decrypt_local_secret(
    s_local_dpapi: &[u8],
    dpapi: &dyn CryptoProvider,
) -> Result<Zeroizing<[u8; LOCAL_SECRET_LEN]>, String> {
    let plain = Zeroizing::new(dpapi.decrypt(s_local_dpapi).map_err(|e| {
        format!(
            "{}: {}",
            tr(
                "当前 Windows 用户无法解密本地保护因子（可能切换了系统账户或机器）",
                "Current Windows user cannot decrypt local DPAPI factor (different OS account or PC)"
            ),
            e
        )
    })?);
    if plain.len() != LOCAL_SECRET_LEN {
        return Err(tr(
            "本地 DPAPI 保护因子长度损坏",
            "Local DPAPI secret factor length is corrupted",
        )
        .to_string());
    }
    let mut out = Zeroizing::new([0u8; LOCAL_SECRET_LEN]);
    out.copy_from_slice(&plain);
    Ok(out)
}

fn serialize_guard_envelope(env: &KeyGuardEnvelopeV2) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec_pretty(env).map_err(|e| {
        format!(
            "{}: {}",
            tr("序列化 SWPQCGD2 信封失败", "Failed to serialize SWPQCGD2 envelope"),
            e
        )
    })?;
    let mut out = Vec::with_capacity(KEY_GUARD_MAGIC.len() + json.len());
    out.extend_from_slice(KEY_GUARD_MAGIC);
    out.extend_from_slice(&json);
    Ok(out)
}

fn read_guard_envelope(key_path: &Path) -> Result<KeyGuardEnvelopeV2, String> {
    let raw = std::fs::read(key_path).map_err(|e| {
        format!(
            "{}: {}",
            tr("读取主密钥文件失败", "Failed to read master key file"),
            e
        )
    })?;
    if !raw.starts_with(KEY_GUARD_MAGIC) {
        return Err(tr(
            "主密钥文件缺少 SWPQCGD2 信封头",
            "Master key file does not have a SWPQCGD2 header",
        )
        .to_string());
    }
    serde_json::from_slice(&raw[KEY_GUARD_MAGIC.len()..]).map_err(|e| {
        format!(
            "{}: {}",
            tr("解析 SWPQCGD2 主密钥信封失败", "Failed to parse SWPQCGD2 master key envelope"),
            e
        )
    })
}

/// Write `bytes` to a sibling temporary file, flush to disk, and atomically rename over `target`.
fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "{}: {}",
                tr("创建目录失败", "Failed to create directory"),
                e
            )
        })?;
    }
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("keyfile");
    let tmp_path = parent.join(format!(".{}.{}.tmp", file_name, Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "{} ({}): {}",
            tr("写入临时密钥文件失败", "Failed to write temporary key file"),
            target.display(),
            e
        ));
    }

    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "{} ({}): {}",
            tr("原子替换密钥文件失败", "Failed to atomically replace key file"),
            target.display(),
            e
        ));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return Err(format!("字段 {} 十六进制长度异常", field));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("字段 {} 含非法十六进制字符", field))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("字段 {} 含非法十六进制字符", field))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_decode_exact<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    let vec = hex_decode(s, field)?;
    vec.try_into()
        .map_err(|_| format!("字段 {} 长度不等于 {} 字节", field, N))
}

// ============================================================================
// 6. Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Storage;

    /// Deterministic local DPAPI test double simulating per-machine/per-user OS binding.
    struct MockDpapi {
        machine_tag: u8,
    }

    impl MockDpapi {
        fn new(machine_tag: u8) -> Arc<Self> {
            Arc::new(Self { machine_tag })
        }
    }

    impl CryptoProvider for MockDpapi {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
            let mut out = Vec::with_capacity(5 + plaintext.len());
            out.extend_from_slice(b"DPAPI");
            out.push(self.machine_tag);
            for &b in plaintext {
                out.push(b ^ self.machine_tag ^ 0xA5);
            }
            Ok(out)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
            if ciphertext.len() < 6 || &ciphertext[..5] != b"DPAPI" {
                return Err("not a MockDpapi blob".to_string());
            }
            if ciphertext[5] != self.machine_tag {
                return Err("DPAPI machine/user mismatch".to_string());
            }
            Ok(ciphertext[6..]
                .iter()
                .map(|&b| b ^ self.machine_tag ^ 0xA5)
                .collect())
        }
    }

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("switchenv_kg_{}_{}", prefix, Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn key_path(&self) -> PathBuf {
            self.0.join("pqc_master.key")
        }

        fn db_path(&self) -> PathBuf {
            self.0.join("switchenv.db")
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn legacy_v1_dpapi_upgrade_and_zero_db_migration_across_all_three_modes() {
        let dir = TempDirGuard::new("v1_upgrade_3modes");
        let key_path = dir.key_path();
        let db_path = dir.db_path();
        let dpapi = MockDpapi::new(0x42);

        // 1. Simulate legacy v1 installation: `pqc_master.key` created by `PqcEnvelopeCrypto::load_or_create`
        //    with NO `key_guard.json` on disk, plus an existing legacy-DPAPI ciphertext record AND a PQC record in SQLite.
        let legacy_dpapi_blob = dpapi.encrypt(b"pre-pqc-legacy-secret").unwrap();
        let pqc_v1 = Arc::new(PqcEnvelopeCrypto::load_or_create(&key_path, dpapi.clone()).unwrap());
        let raw_cipher_v1 = pqc_v1.encrypt(b"DB_ROW_SECRET=alpha-2026").unwrap();

        let lockable = Arc::new(LockableCrypto::new_unlocked(pqc_v1));
        let storage = Storage::open_path(&db_path, lockable.clone()).unwrap();
        let created_prof = storage
            .create_profile(
                "ProdCluster",
                "Zero-migration test",
                "DATABASE_URL=postgres://prod.internal/app\nAPI_TOKEN=tok_live_999",
                vec![r"C:\Tools\bin".to_string()],
            )
            .unwrap();

        // Missing `key_guard.json` cleanly detects `KeyProtectionMode::Dpapi`.
        let initial_cfg = load_key_guard_config_for_key(&key_path).unwrap();
        assert_eq!(initial_cfg.mode, KeyProtectionMode::Dpapi);

        // Save bootstrap UI preferences prior to switching modes.
        let prefs = BootstrapUiPrefs {
            language: Some(Language::En),
            appearance: AppearanceSetting::Dark,
            run_as_admin: true,
        };
        save_bootstrap_ui_prefs_for_key(&key_path, prefs.clone()).unwrap();

        // 2. Switch Dpapi -> MasterPassword WITHOUT touching `switchenv.db`!
        let exported_kp = lockable.export_keypair_bytes().unwrap();
        let mp_out = configure_master_password_mode_with_params(
            &key_path,
            Some(&exported_kp),
            "Correct-Horse-Battery-Staple!",
            Some("XKCD 936".to_string()),
            None,
            dpapi.clone(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        assert_eq!(
            mp_out.config.mode,
            KeyProtectionMode::MasterPassword {
                hint: Some("XKCD 936".to_string())
            }
        );
        // Bootstrap UI prefs are preserved across mode transitions!
        assert_eq!(mp_out.config.ui_prefs, prefs);

        // Lock `LockableCrypto` -> Storage reads must fail while locked, without permanently poisoning write state.
        lockable.lock();
        assert!(lockable.is_locked());
        assert!(lockable.encrypt(b"test").is_err());
        assert!(lockable.decrypt(&raw_cipher_v1).is_err());
        assert!(storage.list_profiles().is_err());
        assert!(storage.read_only_error().is_none());

        // Unlock via Master Password -> existing DB rows, raw PQC ciphertext, and legacy v1 DPAPI ciphertext all decrypt!
        let (pqc_mp, session_key) = unlock_with_master_password(
            &key_path,
            "Correct-Horse-Battery-Staple!",
            dpapi.clone(),
        )
        .unwrap();
        assert_eq!(*session_key, *mp_out.session_key);
        lockable.unlock(Arc::new(pqc_mp));
        assert!(!lockable.is_locked());
        assert_eq!(lockable.decrypt(&raw_cipher_v1).unwrap(), b"DB_ROW_SECRET=alpha-2026");
        assert_eq!(lockable.decrypt(&legacy_dpapi_blob).unwrap(), b"pre-pqc-legacy-secret");
        assert_eq!(storage.get_profile(&created_prof.id).unwrap().unwrap(), created_prof);

        // Lock again and unlock via volatile `session_key` (no password needed!).
        lockable.lock();
        let pqc_sess = unlock_with_session_key(&key_path, &session_key, dpapi.clone()).unwrap();
        lockable.unlock(Arc::new(pqc_sess));
        assert_eq!(storage.get_profile(&created_prof.id).unwrap().unwrap(), created_prof);

        // 3. Switch MasterPassword -> UsbHiddenVolume WITHOUT touching `switchenv.db`!
        let exported_kp2 = lockable.export_keypair_bytes().unwrap();
        let usb_out = configure_usb_hidden_volume_mode(
            &key_path,
            Some(&exported_kp2),
            UsbKeyBinding::GenerateNew,
            Some("SanDisk Extreme".to_string()),
            None,
            dpapi.clone(),
        )
        .unwrap();
        assert_eq!(usb_out.key_id.len(), 8);
        assert_eq!(usb_out.formatted_key_id().len(), 9);
        assert!(usb_out.recovery_code.starts_with("SWENV-"));
        assert_eq!(usb_out.recovery_code.len(), 35);

        // Lock and unlock with 32B USB secret (`s_usb`)
        lockable.lock();
        let pqc_usb =
            unlock_with_usb_secret(&key_path, &*usb_out.usb_secret, dpapi.clone()).unwrap();
        lockable.unlock(Arc::new(pqc_usb));
        assert_eq!(storage.get_profile(&created_prof.id).unwrap().unwrap(), created_prof);
        assert_eq!(lockable.decrypt(&raw_cipher_v1).unwrap(), b"DB_ROW_SECRET=alpha-2026");

        // Lock and unlock with Emergency Recovery Code (testing lowercase & stripped hyphens tolerance too!)
        lockable.lock();
        let messy_code = usb_out.recovery_code.to_ascii_lowercase().replace('-', " ");
        let pqc_rec = unlock_with_recovery_code(&key_path, &messy_code, dpapi.clone()).unwrap();
        lockable.unlock(Arc::new(pqc_rec));
        assert_eq!(storage.get_profile(&created_prof.id).unwrap().unwrap(), created_prof);

        // Also test binding an existing `(key_id, s_usb)` already present on a USB hidden volume
        let (existing_id, existing_s_usb) = generate_usb_key_material().unwrap();
        let formatted_input_id = format_usb_key_id(&existing_id).to_ascii_lowercase();
        let usb_bound = configure_usb_hidden_volume_mode(
            &key_path,
            Some(&*lockable.export_keypair_bytes().unwrap()),
            UsbKeyBinding::BindExisting {
                key_id: &formatted_input_id,
                usb_secret: &*existing_s_usb,
            },
            Some("ExistingKeyDrive".to_string()),
            None,
            dpapi.clone(),
        )
        .unwrap();
        assert!(usb_key_id_matches(&usb_bound.key_id, &existing_id));
        let pqc_bound =
            unlock_with_usb_secret(&key_path, &*existing_s_usb, dpapi.clone()).unwrap();
        assert_eq!(pqc_bound.decrypt(&raw_cipher_v1).unwrap(), b"DB_ROW_SECRET=alpha-2026");

        // 4. Switch UsbHiddenVolume -> Dpapi back to single-machine mode WITHOUT touching `switchenv.db`!
        let (_, dpapi_cfg) = configure_dpapi_mode(
            &key_path,
            Some(&*lockable.export_keypair_bytes().unwrap()),
            None,
            dpapi.clone(),
        )
        .unwrap();
        assert_eq!(dpapi_cfg.mode, KeyProtectionMode::Dpapi);
        assert_eq!(dpapi_cfg.ui_prefs, prefs);

        let pqc_dpapi = unlock_or_create_dpapi(&key_path, dpapi.clone()).unwrap();
        lockable.unlock(Arc::new(pqc_dpapi));
        assert_eq!(storage.get_profile(&created_prof.id).unwrap().unwrap(), created_prof);
        assert_eq!(lockable.decrypt(&raw_cipher_v1).unwrap(), b"DB_ROW_SECRET=alpha-2026");
    }

    #[test]
    fn rejects_wrong_password_wrong_session_wrong_usb_wrong_recovery_and_other_machine_dpapi() {
        let dir = TempDirGuard::new("negative_auth");
        let key_path = dir.key_path();
        let dpapi_pc1 = MockDpapi::new(0x11);
        let dpapi_pc2 = MockDpapi::new(0x22);

        // Master Password negative checks
        let mp = configure_master_password_mode_with_params(
            &key_path,
            None,
            "MyStrongMasterPass#1",
            None,
            None,
            dpapi_pc1.clone(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();

        // Wrong password rejected
        assert!(unlock_with_master_password(&key_path, "WrongPassword", dpapi_pc1.clone()).is_err());
        // Empty password rejected
        assert!(unlock_with_master_password(&key_path, "", dpapi_pc1.clone()).is_err());
        // Correct password on different OS user/PC (DPAPI factor mismatch) rejected!
        assert!(
            unlock_with_master_password(&key_path, "MyStrongMasterPass#1", dpapi_pc2.clone())
                .is_err()
        );
        // Wrong session key rejected
        let mut bad_session = *mp.session_key;
        bad_session[0] ^= 0xFF;
        assert!(unlock_with_session_key(&key_path, &bad_session, dpapi_pc1.clone()).is_err());
        // Session key on wrong OS user/PC rejected
        assert!(unlock_with_session_key(&key_path, &mp.session_key, dpapi_pc2.clone()).is_err());
        // Wrong mode unlock calls rejected
        assert!(unlock_with_usb_secret(&key_path, &[7u8; 32], dpapi_pc1.clone()).is_err());
        assert!(unlock_or_create_dpapi(&key_path, dpapi_pc1.clone()).is_err());

        // USB Hidden Volume negative checks
        let kp = mp.pqc.to_keypair_bytes();
        let usb = configure_usb_hidden_volume_mode(
            &key_path,
            Some(&kp),
            UsbKeyBinding::GenerateNew,
            None,
            None,
            dpapi_pc1.clone(),
        )
        .unwrap();

        // Wrong USB secret rejected
        let mut bad_usb = *usb.usb_secret;
        bad_usb[31] ^= 0x01;
        assert!(unlock_with_usb_secret(&key_path, &bad_usb, dpapi_pc1.clone()).is_err());
        // Invalid USB secret length rejected
        assert!(unlock_with_usb_secret(&key_path, &[0u8; 16], dpapi_pc1.clone()).is_err());
        // Stolen USB drive on another machine without `s_local` DPAPI rejected!
        assert!(unlock_with_usb_secret(&key_path, &*usb.usb_secret, dpapi_pc2.clone()).is_err());
        // Wrong recovery code rejected
        let mut mutated_code = (*usb.recovery_code).clone();
        let replacement = if mutated_code.ends_with('A') { 'B' } else { 'A' };
        mutated_code.pop();
        mutated_code.push(replacement);
        assert!(unlock_with_recovery_code(&key_path, &mutated_code, dpapi_pc1.clone()).is_err());
        // Ambiguous character (`0` or `1`) rejected clearly
        assert!(unlock_with_recovery_code(
            &key_path,
            "SWENV-0000-1111-AAAA-BBBB-CCCC-DDDD",
            dpapi_pc1
        )
        .is_err());
    }

    #[test]
    fn cross_computer_transfer_bundle_standalone_and_usb_bound_roundtrip() {
        let dir_pc_a = TempDirGuard::new("transfer_pc_a");
        let dir_pc_b = TempDirGuard::new("transfer_pc_b");
        let dpapi_a = MockDpapi::new(0xAA);
        let dpapi_b = MockDpapi::new(0xBB);

        // PC A creates master keypair and encrypts profiles in `switchenv.db`.
        let (pqc_a, _) =
            configure_dpapi_mode(&dir_pc_a.key_path(), None, None, dpapi_a.clone()).unwrap();
        let pqc_a = Arc::new(pqc_a);
        let ciphertext_from_a = pqc_a.encrypt(b"CROSS_PC_DB_SECRET=shared-kem-key").unwrap();

        let storage_a = Storage::open_in_memory(pqc_a.clone()).unwrap();
        storage_a
            .create_profile("Work AWS", "Prod keys", "AWS_PROFILE=prod", vec![])
            .unwrap();
        storage_a
            .create_profile("Local Rust", "Dev cargo", "RUST_LOG=debug", vec![r"D:\cargo\bin".into()])
            .unwrap();
        let profiles_a = storage_a.list_profiles().unwrap();
        let kp_a = pqc_a.to_keypair_bytes();

        // Case 1: Standalone `.swenvkey` export (`usb_secret_binding = None`) with profiles snapshot
        let bundle_standalone = create_transfer_bundle_with_params(
            &kp_a,
            "Export-Passphrase-2026!",
            None,
            Some(profiles_a.clone()),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        assert!(bundle_standalone.starts_with(b"SWENVXFR"));

        let meta1 = inspect_transfer_bundle(&bundle_standalone).unwrap();
        assert!(!meta1.requires_usb_secret);
        assert!(meta1.has_profiles);
        assert_eq!(meta1.profile_count, 2);

        // Wrong passphrase or unexpected USB binding fails
        assert!(open_transfer_bundle(&bundle_standalone, "WrongPass", None).is_err());
        assert!(
            open_transfer_bundle(&bundle_standalone, "Export-Passphrase-2026!", Some(&[1u8; 32]))
                .is_err()
        );

        // Tampering with header metadata (e.g. flipping byte in header JSON) fails AEAD authentication!
        let mut tampered_bundle = bundle_standalone.clone();
        tampered_bundle[20] ^= 0x01;
        assert!(open_transfer_bundle(&tampered_bundle, "Export-Passphrase-2026!", None).is_err());

        // PC B opens standalone bundle and wraps imported keypair under PC B's own MasterPassword!
        let opened1 =
            open_transfer_bundle(&bundle_standalone, "Export-Passphrase-2026!", None).unwrap();
        assert_eq!(opened1.profiles_snapshot.as_ref().unwrap(), &profiles_a);

        let pc_b_mp = configure_master_password_mode_with_params(
            &dir_pc_b.key_path(),
            Some(&opened1.keypair_bytes),
            "PcB-Local-Master-Pwd",
            None,
            None,
            dpapi_b.clone(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        // PC B can directly decrypt ciphertext originally encrypted on PC A!
        assert_eq!(
            pc_b_mp.pqc.decrypt(&ciphertext_from_a).unwrap(),
            b"CROSS_PC_DB_SECRET=shared-kem-key"
        );

        // Case 2: USB-bound transfer bundle (`usb_secret_binding = Some(&s_usb)`), key-only (`profiles_snapshot = None`)
        let (_, s_usb) = generate_usb_key_material().unwrap();
        let bundle_usb = create_transfer_bundle_with_params(
            &kp_a,
            "USB-Pin-8899",
            Some(&*s_usb),
            None,
            Argon2Params::fast_for_tests(),
        )
        .unwrap();

        let meta2 = inspect_transfer_bundle(&bundle_usb).unwrap();
        assert!(meta2.requires_usb_secret);
        assert!(!meta2.has_profiles);
        assert_eq!(meta2.profile_count, 0);

        // Missing `s_usb` or wrong `s_usb` fails even with the right passphrase!
        assert!(open_transfer_bundle(&bundle_usb, "USB-Pin-8899", None).is_err());
        let mut wrong_s_usb = *s_usb;
        wrong_s_usb[0] ^= 0x55;
        assert!(open_transfer_bundle(&bundle_usb, "USB-Pin-8899", Some(&wrong_s_usb)).is_err());

        // Correct passphrase + matching `s_usb` succeeds on PC B!
        let opened2 = open_transfer_bundle(&bundle_usb, "USB-Pin-8899", Some(&*s_usb)).unwrap();
        assert!(opened2.profiles_snapshot.is_none());
        let pqc_b2 = opened2.to_pqc(Some(dpapi_b)).unwrap();
        assert_eq!(
            pqc_b2.decrypt(&ciphertext_from_a).unwrap(),
            b"CROSS_PC_DB_SECRET=shared-kem-key"
        );

        // Importing snapshot profiles into PC B's Storage works transactionally
        let storage_b = Storage::open_in_memory(Arc::new(pqc_b2)).unwrap();
        let imported = storage_b
            .import_profiles_snapshot(opened1.profiles_snapshot.as_ref().unwrap(), false)
            .unwrap();
        assert_eq!(imported, 2);
        assert_eq!(storage_b.list_profiles().unwrap().len(), 2);
    }

    #[test]
    fn recovery_code_120bit_bijection_key_id_formatting_and_crash_reconciliation() {
        // 120-bit boundary patterns
        for pattern in [[0u8; 15], [0xFFu8; 15], [0xA5u8; 15]] {
            let code = encode_recovery_code(&pattern);
            assert!(code.starts_with("SWENV-"));
            assert_eq!(code.len(), 35);
            let decoded = parse_recovery_code(&code).unwrap();
            assert_eq!(*decoded, pattern);
        }

        // Key ID formatting & matching
        assert_eq!(normalize_usb_key_id("8f3a-c91e"), "8F3AC91E");
        assert_eq!(format_usb_key_id("8f3ac91e"), "8F3A-C91E");
        assert!(usb_key_id_matches("8f3a-c91e", "8F3AC91E"));
        assert!(!usb_key_id_matches("8f3a-c91e", "8F3AC91F"));

        // Crash-consistency reconciliation: deleting `key_guard.json` still recovers mode from `SWPQCGD2`
        let dir = TempDirGuard::new("reconcile");
        let key_path = dir.key_path();
        let dpapi = MockDpapi::new(0x77);
        configure_usb_hidden_volume_mode(
            &key_path,
            None,
            UsbKeyBinding::BindExisting {
                key_id: "8f3a-c91e",
                usb_secret: &[0x33u8; 32],
            },
            Some("MyKingston".to_string()),
            None,
            dpapi,
        )
        .unwrap();

        let guard_path = guard_path_for_key_path(&key_path);
        std::fs::remove_file(&guard_path).unwrap();

        let recovered_cfg = load_key_guard_config_for_key(&key_path).unwrap();
        assert_eq!(
            recovered_cfg.mode,
            KeyProtectionMode::UsbHiddenVolume {
                key_id: "8F3AC91E".to_string(),
                device_label: Some("MyKingston".to_string()),
            }
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_real_dpapi_with_key_guard_modes() {
        use crate::platform::windows::DpapiCrypto;

        let dir = TempDirGuard::new("win_dpapi_real");
        let key_path = dir.key_path();
        let dpapi: Arc<dyn CryptoProvider> = Arc::new(DpapiCrypto);

        let mp = configure_master_password_mode_with_params(
            &key_path,
            None,
            "Win32-Real-DPAPI-Pass!",
            Some("Real Win32".to_string()),
            None,
            dpapi.clone(),
            Argon2Params::fast_for_tests(),
        )
        .unwrap();
        let ct = mp.pqc.encrypt(b"win32-dpapi-bound-secret").unwrap();

        let (pqc_unlocked, sess) =
            unlock_with_master_password(&key_path, "Win32-Real-DPAPI-Pass!", dpapi.clone())
                .unwrap();
        assert_eq!(pqc_unlocked.decrypt(&ct).unwrap(), b"win32-dpapi-bound-secret");

        let pqc_from_sess = unlock_with_session_key(&key_path, &sess, dpapi).unwrap();
        assert_eq!(pqc_from_sess.decrypt(&ct).unwrap(), b"win32-dpapi-bound-secret");
    }
}
