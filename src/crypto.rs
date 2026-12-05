use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier as _, phc::PasswordHash},
};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use totp_rs::{Algorithm as TotpAlgorithm, Builder as TotpBuilder, Secret, Totp};
use zeroize::Zeroizing;

pub const DEFAULT_M_COST: u32 = 65_536;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;

pub const MIN_M_COST: u32 = 19_456;
pub const MAX_M_COST: u32 = 1_048_576;
pub const MIN_T_COST: u32 = 1;
pub const MAX_T_COST: u32 = 20;
pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 16;
pub const MIN_SALT_LEN: usize = 8;
pub const MIN_HASH_LEN: usize = 16;
pub const MIN_TOTP_SECRET_BYTES: usize = 16;

const MAX_CONCURRENT_ARGON2: usize = 4;
const VERIFY_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost: DEFAULT_M_COST,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyBusy;

#[derive(Debug)]
pub struct PasswordVerifier {
    semaphore: Arc<Semaphore>,
    dummy_hash: String,
}

impl PasswordVerifier {
    pub fn new(dummy_params: Argon2Params) -> Result<Self, String> {
        let dummy_hash =
            hash_password_with_params(b"rs-auth-dummy-password-material", dummy_params)?;
        Ok(Self {
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2)),
            dummy_hash,
        })
    }

    pub async fn verify_password(
        &self,
        stored_hash: Option<&str>,
        password: Zeroizing<String>,
    ) -> Result<bool, VerifyBusy> {
        let permit = tokio::time::timeout(
            VERIFY_ACQUIRE_TIMEOUT,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| VerifyBusy)?
        .map_err(|_| VerifyBusy)?;

        let candidate_hash = stored_hash.unwrap_or(&self.dummy_hash).to_string();
        let is_real_user = stored_hash.is_some();

        let matched = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let Ok(parsed) = PasswordHash::new(&candidate_hash) else {
                return false;
            };
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
                && is_real_user
        })
        .await
        .unwrap_or(false);

        Ok(matched)
    }
}

pub fn validate_password_hash(phc: &str) -> Result<Argon2Params, String> {
    let parsed = PasswordHash::new(phc).map_err(|e| format!("invalid Argon2 PHC hash: {e}"))?;
    if parsed.algorithm != argon2::ARGON2ID_IDENT {
        return Err(format!(
            "unsupported password hash algorithm '{}'; only argon2id is allowed",
            parsed.algorithm
        ));
    }

    let version_num = parsed
        .version
        .ok_or_else(|| "Argon2id hash must explicitly specify v=19".to_string())?;
    let version = Version::try_from(version_num)
        .map_err(|_| format!("unsupported Argon2 version {version_num}; expected v=19"))?;
    if version != Version::V0x13 {
        return Err("Argon2id hash version must be v=19".to_string());
    }

    let params =
        Params::try_from(&parsed).map_err(|e| format!("invalid Argon2id parameters: {e}"))?;
    let m_cost = params.m_cost();
    let t_cost = params.t_cost();
    let p_cost = params.p_cost();

    if !(MIN_M_COST..=MAX_M_COST).contains(&m_cost) {
        return Err(format!(
            "Argon2id m_cost {m_cost} KiB out of allowed range {MIN_M_COST}..={MAX_M_COST}"
        ));
    }
    if !(MIN_T_COST..=MAX_T_COST).contains(&t_cost) {
        return Err(format!(
            "Argon2id t_cost {t_cost} out of allowed range {MIN_T_COST}..={MAX_T_COST}"
        ));
    }
    if !(MIN_P_COST..=MAX_P_COST).contains(&p_cost) {
        return Err(format!(
            "Argon2id p_cost {p_cost} out of allowed range {MIN_P_COST}..={MAX_P_COST}"
        ));
    }

    let salt_len = parsed.salt.as_ref().map_or(0, |s| s.as_ref().len());
    if salt_len < MIN_SALT_LEN {
        return Err(format!(
            "Argon2id salt length {salt_len} bytes is below minimum {MIN_SALT_LEN}"
        ));
    }

    let hash_len = parsed
        .hash
        .as_ref()
        .map_or(0, argon2::password_hash::phc::Output::len);
    if hash_len < MIN_HASH_LEN {
        return Err(format!(
            "Argon2id output length {hash_len} bytes is below minimum {MIN_HASH_LEN}"
        ));
    }

    Ok(Argon2Params {
        m_cost,
        t_cost,
        p_cost,
    })
}

pub fn hash_password(password: &[u8]) -> Result<String, String> {
    hash_password_with_params(password, Argon2Params::default())
}

pub fn hash_password_with_params(password: &[u8], cfg: Argon2Params) -> Result<String, String> {
    let params = Params::new(cfg.m_cost, cfg.t_cost, cfg.p_cost, Some(32))
        .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password(password)
        .map(|h| h.to_string())
        .map_err(|e| format!("failed to hash password: {e}"))
}

pub fn build_totp(raw_base32: &str, username: &str, issuer: &str) -> Result<Totp, String> {
    if raw_base32.is_empty() {
        return Err("totp_secret cannot be empty".to_string());
    }
    if raw_base32
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("totp_secret must not contain whitespace or control characters".to_string());
    }
    if !raw_base32
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' | b'='))
    {
        return Err("totp_secret contains invalid Base32 characters".to_string());
    }

    if raw_base32.contains('=') {
        if !raw_base32.len().is_multiple_of(8) {
            return Err("padded totp_secret length must be a multiple of 8".to_string());
        }
        let pad_count = raw_base32.chars().rev().take_while(|&c| c == '=').count();
        if !matches!(pad_count, 1 | 3 | 4 | 6) {
            return Err("totp_secret has invalid RFC 4648 Base32 padding".to_string());
        }
    }

    let unpadded = raw_base32.trim_end_matches('=');
    if unpadded.is_empty() || unpadded.contains('=') {
        return Err("totp_secret has misplaced Base32 padding".to_string());
    }

    let upper_unpadded = Zeroizing::new(unpadded.to_ascii_uppercase());
    let secret = Secret::try_from_base32(&*upper_unpadded)
        .map_err(|_| "invalid Base32 totp_secret".to_string())?;

    let canonical = Zeroizing::new(secret.to_base32());
    if *canonical != *upper_unpadded {
        return Err(
            "totp_secret is non-canonical Base32 (stray trailing bits or invalid quantum)"
                .to_string(),
        );
    }

    if secret.as_bytes().len() < MIN_TOTP_SECRET_BYTES {
        return Err(format!(
            "totp_secret must decode to at least {MIN_TOTP_SECRET_BYTES} bytes (128 bits)"
        ));
    }

    TotpBuilder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some(issuer))
        .with_account_name(username)
        .build()
        .map_err(|e| format!("invalid TOTP configuration: {e}"))
}

pub fn verify_totp_at(totp: &Totp, raw_input: &str, unix_secs: u64) -> Option<u64> {
    let cleaned: String = raw_input
        .chars()
        .filter(|&c| c != ' ' && c != '-')
        .collect();
    if cleaned.len() != 6 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    totp.check(&cleaned, unix_secs)
}

pub fn verify_totp(totp: &Totp, raw_input: &str) -> Option<u64> {
    let unix_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    verify_totp_at(totp, raw_input, unix_secs)
}

pub fn generate_totp(username: &str, issuer: &str) -> Result<(Zeroizing<String>, String), String> {
    let mut raw = Zeroizing::new([0u8; 20]);
    getrandom::fill(&mut *raw).map_err(|e| format!("OS RNG failure: {e}"))?;
    let secret = Secret::new_stack(*raw);
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some(issuer))
        .with_account_name(username)
        .build()
        .map_err(|e| format!("failed to build TOTP secret: {e}"))?;
    let url = totp
        .to_url()
        .map_err(|e| format!("failed to format otpauth URL: {e}"))?;
    let base32 = Zeroizing::new(totp.secret().to_base32());
    Ok((base32, url))
}

pub fn credential_fingerprint(
    password_hash: &str,
    totp_secret: Option<&str>,
    session_version: u32,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password_hash.as_bytes());
    hasher.update([0u8]);
    if let Some(sec) = totp_secret {
        hasher.update(sec.as_bytes());
    }
    hasher.update([0u8]);
    hasher.update(session_version.to_be_bytes());
    let digest = hasher.finalize();
    let prefix = digest.get(..16).unwrap_or(digest.as_slice());
    hex::encode(prefix)
}

pub fn random_hex(byte_len: usize) -> Result<String, String> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    getrandom::fill(&mut buf).map_err(|e| format!("OS RNG failure: {e}"))?;
    Ok(hex::encode(&*buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_validation_accepts_default_and_rejects_weak() {
        let phc = hash_password(b"correct horse battery staple").unwrap();
        let params = validate_password_hash(&phc).unwrap();
        assert_eq!(params, Argon2Params::default());

        assert!(validate_password_hash("$argon2i$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash").is_err());
        assert!(
            validate_password_hash(
                "$argon2id$v=19$m=8192,t=3,p=1$c29tZXNhbHQxMjM0$0000000000000000000000"
            )
            .is_err()
        );
        assert!(validate_password_hash("plaintext").is_err());
    }

    #[tokio::test]
    async fn password_verifier_rejects_unknown_users_and_checks_real_users() {
        let phc = hash_password_with_params(
            b"hunter2",
            Argon2Params {
                m_cost: MIN_M_COST,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap();
        let verifier = PasswordVerifier::new(Argon2Params {
            m_cost: MIN_M_COST,
            t_cost: 1,
            p_cost: 1,
        })
        .unwrap();

        assert!(
            verifier
                .verify_password(Some(&phc), Zeroizing::new("hunter2".to_string()))
                .await
                .unwrap()
        );
        assert!(
            !verifier
                .verify_password(Some(&phc), Zeroizing::new("wrong".to_string()))
                .await
                .unwrap()
        );
        assert!(
            !verifier
                .verify_password(None, Zeroizing::new("hunter2".to_string()))
                .await
                .unwrap()
        );
    }

    #[test]
    fn totp_validation_and_verification() {
        let (b32, url) = generate_totp("alice", "rs-auth").unwrap();
        assert!(url.starts_with("otpauth://totp/"));
        let totp = build_totp(&b32, "alice", "rs-auth").unwrap();
        let lower = b32.to_ascii_lowercase();
        assert!(build_totp(&lower, "alice", "rs-auth").is_ok());

        let non_canonical = "AAAAAAAAAAAAAAAAAAAAAAAAAA======";
        assert!(build_totp(non_canonical, "alice", "rs-auth").is_ok());
        let bad_trailing = "AAAAAAAAAAAAAAAAAAAAAAAAAB======";
        assert!(build_totp(bad_trailing, "alice", "rs-auth").is_err());

        assert!(build_totp("JBSWY3DPEHPK3PXP", "alice", "rs-auth").is_err());

        let token = totp.generate(1_700_000_000).to_string();
        let formatted = format!("{} {}", token.get(..3).unwrap(), token.get(3..).unwrap());
        let step = verify_totp_at(&totp, &formatted, 1_700_000_000);
        assert_eq!(step, Some(1_700_000_000 / 30));
        assert_eq!(verify_totp_at(&totp, "12345", 1_700_000_000), None);
        assert_eq!(verify_totp_at(&totp, "abcdef", 1_700_000_000), None);
    }
}
