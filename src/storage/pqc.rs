use crate::storage::CryptoProvider;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use sha3::Sha3_256;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Envelope header: 8-byte magic + 1-byte version (0x01 = ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM).
const PQC_MAGIC: &[u8; 8] = b"SWENVPQC";
const PQC_VERSION: u8 = 0x01;
const HKDF_INFO: &[u8] = b"SwitchEnv-PQC-MLKEM1024-HKDF-SHA3-256-AES256GCM-v1";
const NONCE_LEN: usize = 12;
const KEY_FILE_MAGIC: &[u8; 8] = b"SWPQCKEY";

/// Post-Quantum Envelope Crypto Provider:
/// - Key Encapsulation: NIST FIPS 203 ML-KEM-1024 (Category 5, 256-bit post-quantum security)
/// - Key Derivation: HKDF-SHA3-256
/// - Authenticated Encryption: AES-256-GCM with AAD binding header + KEM ciphertext
/// - Local Master Keypair Protection: wrapped at rest by an inner OS protector (Windows DPAPI)
/// - Legacy Fallback: transparently decrypts pre-PQC DPAPI blobs when upgrading an existing DB
pub struct PqcEnvelopeCrypto {
    ek: ml_kem_1024::EncapsKey,
    dk: ml_kem_1024::DecapsKey,
    legacy_fallback: Option<Arc<dyn CryptoProvider>>,
}

impl PqcEnvelopeCrypto {
    /// Default path for the DPAPI-protected ML-KEM-1024 master keypair.
    pub fn default_key_path() -> Result<PathBuf, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "无法获取 LOCALAPPDATA 目录".to_string())?;
        let dir = base.join("SwitchEnv");
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建密钥目录失败：{}", e))?;
        Ok(dir.join("pqc_master.key"))
    }

    /// Generate an ephemeral in-memory ML-KEM-1024 keypair (useful for unit tests).
    pub fn generate_ephemeral() -> Result<Self, String> {
        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| format!("生成 ML-KEM-1024 密钥对失败：{:?}", e))?;
        Ok(Self {
            ek,
            dk,
            legacy_fallback: None,
        })
    }

    /// Export raw master keypair bytes (`"SWPQCKEY" || ek_bytes || dk_bytes`) wrapped in `Zeroizing`.
    pub fn to_keypair_bytes(&self) -> Zeroizing<Vec<u8>> {
        let ek_bytes = self.ek.clone().into_bytes();
        let dk_bytes = Zeroizing::new(self.dk.clone().into_bytes());
        let mut plain = Zeroizing::new(Vec::with_capacity(
            KEY_FILE_MAGIC.len() + ml_kem_1024::EK_LEN + ml_kem_1024::DK_LEN,
        ));
        plain.extend_from_slice(KEY_FILE_MAGIC);
        plain.extend_from_slice(&ek_bytes);
        plain.extend_from_slice(&*dk_bytes);
        plain
    }

    /// Validate `"SWPQCKEY"` magic and keypair length, reconstructing `PqcEnvelopeCrypto`.
    pub fn from_keypair_bytes(
        plain: &[u8],
        legacy_fallback: Option<Arc<dyn CryptoProvider>>,
    ) -> Result<Self, String> {
        let expected_len = KEY_FILE_MAGIC.len() + ml_kem_1024::EK_LEN + ml_kem_1024::DK_LEN;
        if plain.len() != expected_len || &plain[..KEY_FILE_MAGIC.len()] != KEY_FILE_MAGIC {
            return Err("后量子主密钥文件格式损坏".to_string());
        }
        let ek_start = KEY_FILE_MAGIC.len();
        let dk_start = ek_start + ml_kem_1024::EK_LEN;
        let ek_arr: [u8; ml_kem_1024::EK_LEN] = plain[ek_start..dk_start]
            .try_into()
            .map_err(|_| "ML-KEM-1024 公钥长度异常".to_string())?;
        let dk_arr: Zeroizing<[u8; ml_kem_1024::DK_LEN]> = Zeroizing::new(
            plain[dk_start..]
                .try_into()
                .map_err(|_| "ML-KEM-1024 私钥长度异常".to_string())?,
        );
        let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| format!("解析 ML-KEM-1024 公钥失败：{:?}", e))?;
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr)
            .map_err(|e| format!("解析 ML-KEM-1024 私钥失败：{:?}", e))?;
        Ok(Self {
            ek,
            dk,
            legacy_fallback,
        })
    }

    /// Load an existing DPAPI-protected ML-KEM-1024 master keypair from `key_path`,
    /// or generate and persist a new one on first run.
    pub fn load_or_create(
        key_path: &Path,
        key_protector: Arc<dyn CryptoProvider>,
    ) -> Result<Self, String> {
        if key_path.exists() {
            let encrypted = std::fs::read(key_path)
                .map_err(|e| format!("读取后量子主密钥文件失败：{}", e))?;
            let plain = Zeroizing::new(
                key_protector
                    .decrypt(&encrypted)
                    .map_err(|e| format!("解密后量子主密钥失败：{}", e))?,
            );
            Self::from_keypair_bytes(&plain, Some(key_protector))
        } else {
            if let Some(parent) = key_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("创建密钥目录失败：{}", e))?;
            }
            let (ek, dk) = ml_kem_1024::KG::try_keygen()
                .map_err(|e| format!("生成 ML-KEM-1024 密钥对失败：{:?}", e))?;
            let pqc = Self {
                ek,
                dk,
                legacy_fallback: Some(key_protector.clone()),
            };
            let plain = pqc.to_keypair_bytes();

            let encrypted = key_protector
                .encrypt(&plain)
                .map_err(|e| format!("保护后量子主密钥失败：{}", e))?;
            std::fs::write(key_path, encrypted)
                .map_err(|e| format!("写入后量子主密钥文件失败：{}", e))?;

            Ok(pqc)
        }
    }

    fn derive_aes_key(shared_secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
        let hk = Hkdf::<Sha3_256>::new(Some(PQC_MAGIC), shared_secret);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO, &mut *okm)
            .map_err(|e| format!("HKDF-SHA3-256 密钥派生失败：{:?}", e))?;
        Ok(okm)
    }

    pub fn is_pqc_envelope(blob: &[u8]) -> bool {
        blob.len() >= PQC_MAGIC.len() + 1
            && &blob[..PQC_MAGIC.len()] == PQC_MAGIC
            && blob[PQC_MAGIC.len()] == PQC_VERSION
    }
}

impl CryptoProvider for PqcEnvelopeCrypto {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let (ssk, ct) = self
            .ek
            .try_encaps()
            .map_err(|e| format!("ML-KEM-1024 封装失败：{:?}", e))?;
        let ssk_bytes = Zeroizing::new(ssk.into_bytes());
        let ct_bytes = ct.into_bytes();

        let aes_key = Self::derive_aes_key(&*ssk_bytes)?;
        let cipher = Aes256Gcm::new_from_slice(&*aes_key)
            .map_err(|e| format!("初始化 AES-256-GCM 失败：{:?}", e))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| format!("生成随机 Nonce 失败：{}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Header + KEM ciphertext are bound as AAD so tampering is rejected.
        let mut aad = Vec::with_capacity(PQC_MAGIC.len() + 1 + ml_kem_1024::CT_LEN);
        aad.extend_from_slice(PQC_MAGIC);
        aad.push(PQC_VERSION);
        aad.extend_from_slice(&ct_bytes);

        let aead_ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| format!("AES-256-GCM 加密失败：{:?}", e))?;

        let mut out = Vec::with_capacity(aad.len() + NONCE_LEN + aead_ct.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&aead_ct);
        Ok(out)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        // Backward-compatible fallback for legacy DPAPI-only records
        if !Self::is_pqc_envelope(ciphertext) {
            if let Some(ref fallback) = self.legacy_fallback {
                return fallback.decrypt(ciphertext);
            }
            return Err("密文缺少后量子信封头（SWENVPQC）".to_string());
        }

        let header_and_ct_len = PQC_MAGIC.len() + 1 + ml_kem_1024::CT_LEN;
        let min_len = header_and_ct_len + NONCE_LEN + 16; // + 16-byte GCM tag
        if ciphertext.len() < min_len {
            return Err("后量子密文长度不完整".to_string());
        }

        let aad = &ciphertext[..header_and_ct_len];
        let ct_slice = &ciphertext[PQC_MAGIC.len() + 1..header_and_ct_len];
        let nonce_slice = &ciphertext[header_and_ct_len..header_and_ct_len + NONCE_LEN];
        let aead_ct = &ciphertext[header_and_ct_len + NONCE_LEN..];

        let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct_slice
            .try_into()
            .map_err(|_| "ML-KEM-1024 密文长度异常".to_string())?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| format!("解析 ML-KEM-1024 密文失败：{:?}", e))?;
        let ssk = self
            .dk
            .try_decaps(&ct)
            .map_err(|e| format!("ML-KEM-1024 解封装失败：{:?}", e))?;
        let ssk_bytes = Zeroizing::new(ssk.into_bytes());

        let aes_key = Self::derive_aes_key(&*ssk_bytes)?;
        let cipher = Aes256Gcm::new_from_slice(&*aes_key)
            .map_err(|e| format!("初始化 AES-256-GCM 失败：{:?}", e))?;
        let nonce = Nonce::from_slice(nonce_slice);

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: aead_ct,
                    aad,
                },
            )
            .map_err(|_| "后量子密文认证失败（数据可能已损坏或被篡改）".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_ml_kem_1024_roundtrip_and_tamper_detection() {
        let pqc = PqcEnvelopeCrypto::generate_ephemeral().unwrap();
        let secret = b"API_SECRET_KEY=super-secret-2026-pqc";
        let ct1 = pqc.encrypt(secret).unwrap();
        let ct2 = pqc.encrypt(secret).unwrap();

        assert!(PqcEnvelopeCrypto::is_pqc_envelope(&ct1));
        // Fresh encapsulation + fresh nonce -> randomized ciphertexts
        assert_ne!(ct1, ct2);
        assert_eq!(pqc.decrypt(&ct1).unwrap(), secret);
        assert_eq!(pqc.decrypt(&ct2).unwrap(), secret);

        // Tampering with KEM ciphertext fails AEAD authentication
        let mut tampered_kem = ct1.clone();
        tampered_kem[20] ^= 0xFF;
        assert!(pqc.decrypt(&tampered_kem).is_err());

        // Tampering with payload ciphertext fails AEAD authentication
        let mut tampered_payload = ct1.clone();
        let last = tampered_payload.len() - 1;
        tampered_payload[last] ^= 0x01;
        assert!(pqc.decrypt(&tampered_payload).is_err());
    }

    #[test]
    fn pqc_keypair_bytes_export_and_import_roundtrip() {
        let pqc1 = PqcEnvelopeCrypto::generate_ephemeral().unwrap();
        let ct = pqc1.encrypt(b"cross-mode-keypair-test").unwrap();

        let exported = pqc1.to_keypair_bytes();
        assert!(exported.starts_with(b"SWPQCKEY"));

        let pqc2 = PqcEnvelopeCrypto::from_keypair_bytes(&exported, None).unwrap();
        assert_eq!(pqc2.decrypt(&ct).unwrap(), b"cross-mode-keypair-test");

        // Invalid magic or truncated bytes are rejected
        assert!(PqcEnvelopeCrypto::from_keypair_bytes(b"BADMAGIC", None).is_err());
        assert!(PqcEnvelopeCrypto::from_keypair_bytes(&exported[..32], None).is_err());
    }
}
