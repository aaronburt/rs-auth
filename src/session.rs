use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, HeaderValue};
use cookie::{Cookie, CookieJar, Key, SameSite};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::config::SessionConfig;
use crate::crypto;

const MFA_TTL_SECS: i64 = 300;
const MFA_TTL_U64: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: String,
    pub jti: String,
    pub ver: u32,
    pub fp: String,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaChallenge {
    pub sub: String,
    pub jti: String,
    pub ver: u32,
    pub fp: String,
    pub rd: Option<String>,
    pub exp: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieExtractError {
    DuplicateCookie,
    InvalidHeader,
}

#[derive(Clone)]
pub struct SessionManager {
    key: Key,
    session_cookie_name: String,
    mfa_cookie_name: String,
    csrf_cookie_name: String,
    domain: String,
    expiry_secs: u64,
    version: u32,
    secure: bool,
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("session_cookie_name", &self.session_cookie_name)
            .field("mfa_cookie_name", &self.mfa_cookie_name)
            .field("csrf_cookie_name", &self.csrf_cookie_name)
            .field("domain", &self.domain)
            .field("expiry_secs", &self.expiry_secs)
            .field("version", &self.version)
            .field("secure", &self.secure)
            .finish()
    }
}

impl SessionManager {
    pub fn new(cfg: &SessionConfig, insecure_dev_mode: bool) -> Self {
        Self {
            key: cfg.key.clone(),
            session_cookie_name: cfg.cookie_name.clone(),
            mfa_cookie_name: cfg.mfa_cookie_name.clone(),
            csrf_cookie_name: cfg.csrf_cookie_name.clone(),
            domain: cfg.domain.clone(),
            expiry_secs: cfg.expiry.as_secs(),
            version: cfg.version,
            secure: !insecure_dev_mode,
        }
    }

    pub fn auth_cookie_names(&self) -> [&str; 3] {
        [
            &self.session_cookie_name,
            &self.mfa_cookie_name,
            &self.csrf_cookie_name,
        ]
    }

    pub fn create_session_cookie(
        &self,
        sub: &str,
        fp: &str,
    ) -> Result<(HeaderValue, String, u64), String> {
        let now = unix_now()?;
        let jti = crypto::random_hex(16)?;
        let exp = now.saturating_add(self.expiry_secs);
        let claims = SessionClaims {
            sub: sub.to_string(),
            jti: jti.clone(),
            ver: self.version,
            fp: fp.to_string(),
            iat: now,
            exp,
        };
        let hv = self.seal_session_claims(&claims)?;
        Ok((hv, jti, exp))
    }

    pub fn seal_session_claims(&self, claims: &SessionClaims) -> Result<HeaderValue, String> {
        let payload = serde_json::to_string(claims)
            .map_err(|e| format!("failed to serialize session claims: {e}"))?;
        let max_age_secs = i64::try_from(self.expiry_secs)
            .map_err(|_| "session.expiry exceeds i64 seconds".to_string())?;
        let cookie = Cookie::build((self.session_cookie_name.clone(), payload))
            .domain(self.domain.clone())
            .path("/")
            .http_only(true)
            .secure(self.secure)
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::seconds(max_age_secs))
            .build();
        self.seal_cookie(cookie)
    }

    pub fn open_session_cookie(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<SessionClaims>, CookieExtractError> {
        let Some(raw_val) = extract_single_cookie(headers, &self.session_cookie_name)? else {
            return Ok(None);
        };
        let mut jar = CookieJar::new();
        jar.add_original(Cookie::new(self.session_cookie_name.clone(), raw_val));
        let Some(decrypted) = jar.private(&self.key).get(&self.session_cookie_name) else {
            return Ok(None);
        };
        let Ok(claims) = serde_json::from_str::<SessionClaims>(decrypted.value()) else {
            return Ok(None);
        };
        let Ok(now) = unix_now() else {
            return Ok(None);
        };
        if claims.ver != self.version || claims.exp <= now {
            return Ok(None);
        }
        Ok(Some(claims))
    }

    pub fn clear_session_cookie(&self) -> Result<HeaderValue, String> {
        let mut cookie = Cookie::build((self.session_cookie_name.clone(), ""))
            .domain(self.domain.clone())
            .path("/")
            .http_only(true)
            .secure(self.secure)
            .same_site(SameSite::Lax)
            .build();
        cookie.make_removal();
        HeaderValue::try_from(cookie.to_string())
            .map_err(|e| format!("invalid Set-Cookie header: {e}"))
    }

    pub fn create_mfa_cookie(
        &self,
        sub: &str,
        fp: &str,
        rd: Option<String>,
    ) -> Result<HeaderValue, String> {
        let now = unix_now()?;
        let jti = crypto::random_hex(16)?;
        let challenge = MfaChallenge {
            sub: sub.to_string(),
            jti,
            ver: self.version,
            fp: fp.to_string(),
            rd,
            exp: now.saturating_add(MFA_TTL_U64),
        };
        self.seal_mfa_challenge(&challenge)
    }

    pub fn seal_mfa_challenge(&self, challenge: &MfaChallenge) -> Result<HeaderValue, String> {
        let payload = serde_json::to_string(challenge)
            .map_err(|e| format!("failed to serialize MFA challenge: {e}"))?;
        let cookie = Cookie::build((self.mfa_cookie_name.clone(), payload))
            .path("/")
            .http_only(true)
            .secure(self.secure)
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::seconds(MFA_TTL_SECS))
            .build();
        self.seal_cookie(cookie)
    }

    pub fn open_mfa_cookie(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<MfaChallenge>, CookieExtractError> {
        let Some(raw_val) = extract_single_cookie(headers, &self.mfa_cookie_name)? else {
            return Ok(None);
        };
        let mut jar = CookieJar::new();
        jar.add_original(Cookie::new(self.mfa_cookie_name.clone(), raw_val));
        let Some(decrypted) = jar.private(&self.key).get(&self.mfa_cookie_name) else {
            return Ok(None);
        };
        let Ok(challenge) = serde_json::from_str::<MfaChallenge>(decrypted.value()) else {
            return Ok(None);
        };
        let Ok(now) = unix_now() else {
            return Ok(None);
        };
        if challenge.ver != self.version || challenge.exp <= now {
            return Ok(None);
        }
        Ok(Some(challenge))
    }

    pub fn clear_mfa_cookie(&self) -> Result<HeaderValue, String> {
        let mut cookie = Cookie::build((self.mfa_cookie_name.clone(), ""))
            .path("/")
            .http_only(true)
            .secure(self.secure)
            .same_site(SameSite::Lax)
            .build();
        cookie.make_removal();
        HeaderValue::try_from(cookie.to_string())
            .map_err(|e| format!("invalid Set-Cookie header: {e}"))
    }

    pub fn ensure_csrf_cookie(
        &self,
        headers: &HeaderMap,
    ) -> Result<(String, Option<HeaderValue>), String> {
        if let Ok(Some(existing)) = extract_single_cookie(headers, &self.csrf_cookie_name)
            && is_valid_csrf_token(&existing)
        {
            return Ok((existing, None));
        }

        let token = crypto::random_hex(32)?;
        let cookie = Cookie::build((self.csrf_cookie_name.clone(), token.clone()))
            .path("/")
            .http_only(true)
            .secure(self.secure)
            .same_site(SameSite::Strict)
            .build();
        let hv = HeaderValue::try_from(cookie.to_string())
            .map_err(|e| format!("invalid CSRF Set-Cookie header: {e}"))?;
        Ok((token, Some(hv)))
    }

    pub fn verify_csrf(&self, headers: &HeaderMap, form_token: &str) -> bool {
        let Ok(Some(cookie_token)) = extract_single_cookie(headers, &self.csrf_cookie_name) else {
            return false;
        };
        if !is_valid_csrf_token(&cookie_token) || !is_valid_csrf_token(form_token) {
            return false;
        }
        bool::from(cookie_token.as_bytes().ct_eq(form_token.as_bytes()))
    }

    fn seal_cookie(&self, cookie: Cookie<'static>) -> Result<HeaderValue, String> {
        let name = cookie.name().to_string();
        let mut jar = CookieJar::new();
        jar.private_mut(&self.key).add(cookie);
        let sealed = jar
            .delta()
            .find(|c| c.name() == name)
            .ok_or_else(|| "cookie jar missing sealed cookie delta".to_string())?;
        HeaderValue::try_from(sealed.to_string())
            .map_err(|e| format!("invalid Set-Cookie header: {e}"))
    }
}

pub fn remaining_ttl(exp_unix: u64) -> Duration {
    let Ok(now) = unix_now() else {
        return Duration::ZERO;
    };
    Duration::from_secs(exp_unix.saturating_sub(now))
}

pub fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock is before Unix epoch".to_string())
}

pub fn extract_single_cookie(
    headers: &HeaderMap,
    target_name: &str,
) -> Result<Option<String>, CookieExtractError> {
    let mut found: Option<String> = None;

    for hv in headers.get_all("cookie") {
        let raw = hv.to_str().map_err(|_| CookieExtractError::InvalidHeader)?;
        for item in Cookie::split_parse(raw).flatten() {
            if item.name() == target_name {
                if found.is_some() {
                    return Err(CookieExtractError::DuplicateCookie);
                }
                found = Some(item.value().to_string());
            }
        }
    }

    Ok(found)
}

pub fn strip_auth_cookies(headers: &HeaderMap, names_to_strip: &[&str]) -> Option<String> {
    let mut kept = Vec::new();

    for hv in headers.get_all("cookie") {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for segment in raw.split(';') {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let name = trimmed.split_once('=').map_or(trimmed, |(n, _)| n).trim();
            if names_to_strip.contains(&name) {
                continue;
            }
            kept.push(trimmed);
        }
    }

    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

fn is_valid_csrf_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SessionConfig;

    fn test_session_manager(insecure_dev_mode: bool) -> SessionManager {
        let key_bytes = [0x42_u8; 32];
        let cfg = SessionConfig {
            domain: "example.com".to_string(),
            cookie_name: "rs_auth_session".to_string(),
            mfa_cookie_name: if insecure_dev_mode {
                "rs_auth_mfa".to_string()
            } else {
                "__Host-rs_auth_mfa".to_string()
            },
            csrf_cookie_name: if insecure_dev_mode {
                "rs_auth_csrf".to_string()
            } else {
                "__Host-rs_auth_csrf".to_string()
            },
            expiry: Duration::from_secs(43_200),
            version: 1,
            key: Key::derive_from(&key_bytes),
        };
        SessionManager::new(&cfg, insecure_dev_mode)
    }

    fn set_cookie_to_request_pair(hv: &HeaderValue) -> String {
        hv.to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string()
    }

    #[test]
    fn session_and_mfa_cookies_cannot_cross_decrypt() {
        let mgr = test_session_manager(false);
        let (sess_hv, _, _) = mgr.create_session_cookie("alice", "fp123").unwrap();
        let mfa_hv = mgr
            .create_mfa_cookie(
                "alice",
                "fp123",
                Some("https://app.example.com/".to_string()),
            )
            .unwrap();

        let sess_pair = set_cookie_to_request_pair(&sess_hv);
        let mfa_pair = set_cookie_to_request_pair(&mfa_hv);

        let (_, mfa_cipher) = mfa_pair.split_once('=').unwrap();
        let mut forged = HeaderMap::new();
        forged.insert(
            "cookie",
            HeaderValue::from_str(&format!("rs_auth_session={mfa_cipher}")).unwrap(),
        );
        assert!(mgr.open_session_cookie(&forged).unwrap().is_none());

        let mut valid = HeaderMap::new();
        valid.insert("cookie", HeaderValue::from_str(&sess_pair).unwrap());
        let claims = mgr.open_session_cookie(&valid).unwrap().unwrap();
        assert_eq!(claims.sub, "alice");
        assert_eq!(claims.fp, "fp123");
    }

    #[test]
    fn duplicate_session_cookie_is_rejected() {
        let mgr = test_session_manager(false);
        let (sess_hv, _, _) = mgr.create_session_cookie("alice", "fp").unwrap();
        let pair = set_cookie_to_request_pair(&sess_hv);

        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("{pair}; rs_auth_session=tossed")).unwrap(),
        );
        assert_eq!(
            mgr.open_session_cookie(&headers).unwrap_err(),
            CookieExtractError::DuplicateCookie
        );

        let mut multi_headers = HeaderMap::new();
        multi_headers.append("cookie", HeaderValue::from_str(&pair).unwrap());
        multi_headers.append("cookie", HeaderValue::from_static("rs_auth_session=tossed"));
        assert_eq!(
            mgr.open_session_cookie(&multi_headers).unwrap_err(),
            CookieExtractError::DuplicateCookie
        );
    }

    #[test]
    fn strip_auth_cookies_omits_when_empty_and_preserves_quirky_cookies() {
        let mgr = test_session_manager(false);
        let mut only_auth = HeaderMap::new();
        only_auth.insert(
            "cookie",
            HeaderValue::from_static("rs_auth_session=abc; __Host-rs_auth_csrf=def"),
        );
        assert_eq!(
            strip_auth_cookies(&only_auth, &mgr.auth_cookie_names()),
            None
        );

        let mut mixed = HeaderMap::new();
        mixed.insert(
            "cookie",
            HeaderValue::from_static("app_pref=1; rs_auth_session=abc; quirky=a b c"),
        );
        assert_eq!(
            strip_auth_cookies(&mixed, &mgr.auth_cookie_names()).as_deref(),
            Some("app_pref=1; quirky=a b c")
        );
    }
}
