use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use cookie::Key;
use ipnet::IpNet;
use serde::Deserialize;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::access::{AccessTable, User, host_within_domain, normalize_host};
use crate::crypto::{self, Argon2Params};
use crate::net::validate_redirect_with_policy;

const DEFAULT_TITLE: &str = "rs-auth";
const DEFAULT_COOKIE_NAME: &str = "rs_auth_session";
const DEFAULT_SESSION_EXPIRY: &str = "12h";
const DEFAULT_SESSION_VERSION: u32 = 1;
const DEFAULT_MAX_ATTEMPTS: u32 = 5;
const DEFAULT_LOGIN_WINDOW: &str = "5m";
const DEFAULT_USER_SESSION_VERSION: u32 = 1;

const MIN_SESSION_EXPIRY_SECS: u64 = 60;
const MAX_SESSION_EXPIRY_SECS: u64 = 30 * 86_400;
const MIN_LOGIN_WINDOW_SECS: u64 = 10;
const MAX_LOGIN_WINDOW_SECS: u64 = 86_400;
const MIN_SECRET_BYTES: usize = 32;

const RESERVED_COOKIE_NAMES: &[&str] = &[
    "__host-rs_auth_csrf",
    "__host-rs_auth_mfa",
    "rs_auth_csrf",
    "rs_auth_mfa",
];

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub session: SessionConfig,
    pub login: LoginConfig,
    pub access: AccessTable,
    pub users: HashMap<String, User>,
    pub dummy_argon2_params: Argon2Params,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub address: SocketAddr,
    pub portal_url: String,
    pub portal_host: String,
    pub portal_origin: String,
    pub portal_has_custom_port: bool,
    pub title: String,
    pub trusted_proxies: Vec<IpNet>,
    pub default_redirect_url: Option<String>,
    pub insecure_dev_mode: bool,
}

#[derive(Clone)]
pub struct SessionConfig {
    pub domain: String,
    pub cookie_name: String,
    pub mfa_cookie_name: String,
    pub csrf_cookie_name: String,
    pub expiry: Duration,
    pub version: u32,
    pub key: Key,
}

impl std::fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionConfig")
            .field("domain", &self.domain)
            .field("cookie_name", &self.cookie_name)
            .field("mfa_cookie_name", &self.mfa_cookie_name)
            .field("csrf_cookie_name", &self.csrf_cookie_name)
            .field("expiry", &self.expiry)
            .field("version", &self.version)
            .field("key", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LoginConfig {
    pub max_attempts: u32,
    pub window: Duration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: RawServerConfig,
    session: RawSessionConfig,
    #[serde(default)]
    login: RawLoginConfig,
    #[serde(default)]
    access: BTreeMap<String, RawAccessRule>,
    #[serde(default)]
    users: BTreeMap<String, RawUser>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServerConfig {
    address: String,
    portal_url: String,
    title: Option<String>,
    trusted_proxies: Vec<String>,
    default_redirect_url: Option<String>,
    #[serde(default)]
    insecure_dev_mode: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSessionConfig {
    domain: String,
    cookie_name: Option<String>,
    expiry: Option<String>,
    version: Option<u32>,
    secret: Zeroizing<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLoginConfig {
    max_attempts: Option<u32>,
    window: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccessRule {
    groups: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUser {
    display_name: Option<String>,
    email: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    session_version: Option<u32>,
    password: String,
    totp_secret: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct MinimalAddressFile {
    server: MinimalServerSection,
}

#[derive(Deserialize)]
struct MinimalServerSection {
    address: String,
}

pub fn load_address_only(path: &Path) -> Result<SocketAddr, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
    let parsed: MinimalAddressFile =
        toml::from_str(&raw).map_err(|e| format!("failed to parse [server].address: {e}"))?;
    parsed
        .server
        .address
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid server.address '{}': {e}", parsed.server.address))
}

pub fn load_from_file(path: &Path) -> Result<LoadedConfig, String> {
    let metadata = fs::metadata(path)
        .map_err(|e| format!("failed to stat config '{}': {e}", path.display()))?;
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?,
    );
    let mut loaded = load_from_str(&raw)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            loaded.warnings.push(format!(
                "config file '{}' has permissions {:04o} (group/other bits set); use chmod 600 (and chown 65532:65532 for distroless Docker)",
                path.display(),
                mode & 0o777
            ));
        }
    }

    Ok(loaded)
}

pub fn load_from_str(raw: &str) -> Result<LoadedConfig, String> {
    let raw_cfg: RawConfig =
        toml::from_str(raw).map_err(|e| format!("invalid TOML configuration: {e}"))?;
    validate_and_compile(raw_cfg)
}

pub fn parse_duration(input: &str) -> Result<Duration, String> {
    let trimmed = input.trim();
    let (num_str, multiplier) = if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_u64)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600_u64)
    } else if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400_u64)
    } else {
        return Err(format!(
            "invalid duration '{input}': expected positive integer followed by s, m, h, or d"
        ));
    };

    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid duration '{input}': expected positive integer followed by s, m, h, or d"
        ));
    }

    let value = num_str
        .parse::<u64>()
        .map_err(|_| format!("duration '{input}' overflows u64"))?;
    if value == 0 {
        return Err(format!("duration '{input}' must be greater than zero"));
    }

    let secs = value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration '{input}' overflows u64"))?;
    Ok(Duration::from_secs(secs))
}

fn validate_and_compile(raw: RawConfig) -> Result<LoadedConfig, String> {
    let mut warnings = Vec::new();
    let insecure_dev_mode = raw.server.insecure_dev_mode;
    if insecure_dev_mode {
        warnings.push(
            "server.insecure_dev_mode is true: http:// URLs are permitted and the Secure cookie flag is disabled"
                .to_string(),
        );
    }

    let domain = validate_session_domain(&raw.session.domain, insecure_dev_mode)?;
    let cookie_name = validate_cookie_name(
        raw.session
            .cookie_name
            .as_deref()
            .unwrap_or(DEFAULT_COOKIE_NAME),
    )?;
    let (mfa_cookie_name, csrf_cookie_name) = if insecure_dev_mode {
        ("rs_auth_mfa".to_string(), "rs_auth_csrf".to_string())
    } else {
        (
            "__Host-rs_auth_mfa".to_string(),
            "__Host-rs_auth_csrf".to_string(),
        )
    };

    let expiry_str = raw
        .session
        .expiry
        .as_deref()
        .unwrap_or(DEFAULT_SESSION_EXPIRY);
    let expiry = parse_duration(expiry_str)?;
    if !(MIN_SESSION_EXPIRY_SECS..=MAX_SESSION_EXPIRY_SECS).contains(&expiry.as_secs()) {
        return Err(format!(
            "session.expiry '{expiry_str}' must be between 60s and 30d"
        ));
    }

    let session_version = raw.session.version.unwrap_or(DEFAULT_SESSION_VERSION);
    let key = parse_session_key(&raw.session.secret)?;

    let address = raw
        .server
        .address
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid server.address '{}': {e}", raw.server.address))?;

    let title = raw
        .server
        .title
        .as_deref()
        .unwrap_or(DEFAULT_TITLE)
        .to_string();
    validate_title(&title)?;

    if raw.server.trusted_proxies.is_empty() {
        return Err("server.trusted_proxies must contain at least one IP or CIDR".to_string());
    }
    let mut trusted_proxies = Vec::with_capacity(raw.server.trusted_proxies.len());
    for entry in &raw.server.trusted_proxies {
        let net = entry
            .parse::<IpNet>()
            .map_err(|e| format!("invalid server.trusted_proxies entry '{entry}': {e}"))?;
        trusted_proxies.push(net);
    }

    let (portal_url, portal_host, portal_origin, portal_has_custom_port) =
        validate_portal_url(&raw.server.portal_url, &domain, insecure_dev_mode)?;

    let default_redirect_url = match raw.server.default_redirect_url.as_deref() {
        Some(url) => {
            let validated = validate_redirect_with_policy(
                url,
                &domain,
                &portal_origin,
                insecure_dev_mode,
            )
            .ok_or_else(|| {
                format!(
                    "server.default_redirect_url '{url}' must be a valid redirect target within session.domain and not point to portal_url"
                )
            })?;
            Some(validated)
        }
        None => None,
    };

    let max_attempts = raw.login.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS);
    if !(1..=100).contains(&max_attempts) {
        return Err(format!(
            "login.max_attempts {max_attempts} must be in range 1..=100"
        ));
    }
    let window_str = raw.login.window.as_deref().unwrap_or(DEFAULT_LOGIN_WINDOW);
    let window = parse_duration(window_str)?;
    if !(MIN_LOGIN_WINDOW_SECS..=MAX_LOGIN_WINDOW_SECS).contains(&window.as_secs()) {
        return Err(format!(
            "login.window '{window_str}' must be between 10s and 24h"
        ));
    }

    let access = compile_access_rules(raw.access, &domain, &portal_host)?;

    let CompiledUsers {
        users,
        dummy_params: dummy_argon2_params,
        warnings: mut user_warnings,
    } = compile_users(raw.users, &title)?;
    warnings.append(&mut user_warnings);

    if users.is_empty() {
        warnings.push("no users are configured".to_string());
    } else {
        let held_groups: HashSet<&str> = users
            .values()
            .flat_map(|u| u.groups.iter().map(String::as_str))
            .collect();
        let mut missing: Vec<&str> = access
            .referenced_groups()
            .filter(|g| !held_groups.contains(g))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        for group in missing {
            warnings.push(format!(
                "access rule references group '{group}', which no configured user belongs to"
            ));
        }
    }

    Ok(LoadedConfig {
        config: Config {
            server: ServerConfig {
                address,
                portal_url,
                portal_host,
                portal_origin,
                portal_has_custom_port,
                title,
                trusted_proxies,
                default_redirect_url,
                insecure_dev_mode,
            },
            session: SessionConfig {
                domain,
                cookie_name,
                mfa_cookie_name,
                csrf_cookie_name,
                expiry,
                version: session_version,
                key,
            },
            login: LoginConfig {
                max_attempts,
                window,
            },
            access,
            users,
            dummy_argon2_params,
        },
        warnings,
    })
}

fn validate_session_domain(raw: &str, insecure_dev_mode: bool) -> Result<String, String> {
    if raw.is_empty()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.contains(':')
        || raw.contains('/')
    {
        return Err(format!("invalid session.domain '{raw}'"));
    }

    let lc = raw.to_ascii_lowercase();
    let labels: Vec<&str> = lc.split('.').collect();
    if !insecure_dev_mode && labels.len() < 2 {
        return Err(format!(
            "session.domain '{raw}' must contain at least two labels (e.g. example.com)"
        ));
    }
    if labels.iter().any(|l| {
        l.is_empty()
            || l.starts_with('-')
            || l.ends_with('-')
            || !l
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        return Err(format!("invalid session.domain '{raw}'"));
    }
    Ok(lc)
}

fn validate_cookie_name(raw: &str) -> Result<String, String> {
    if raw.is_empty() || !is_rfc6265_token(raw) {
        return Err(format!("invalid session.cookie_name '{raw}'"));
    }
    let lc = raw.to_ascii_lowercase();
    if lc.starts_with("__host-") {
        return Err(
            "session.cookie_name cannot start with '__Host-' because Domain= is set".to_string(),
        );
    }
    if RESERVED_COOKIE_NAMES.contains(&lc.as_str()) {
        return Err(format!(
            "session.cookie_name '{raw}' collides with internal cookie name"
        ));
    }
    Ok(raw.to_string())
}

fn is_rfc6265_token(s: &str) -> bool {
    s.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            )
    })
}

fn parse_session_key(raw: &Zeroizing<String>) -> Result<Key, String> {
    if raw.is_empty() {
        return Err("session.secret cannot be empty".to_string());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("session.secret must not contain whitespace or control characters".to_string());
    }
    if raw.len() < MIN_SECRET_BYTES * 2 || !raw.len().is_multiple_of(2) {
        return Err(format!(
            "session.secret must be even-length hex of at least {} characters (generate with: rs-auth generate-secret)",
            MIN_SECRET_BYTES * 2
        ));
    }

    let decoded = Zeroizing::new(hex::decode(raw.as_bytes()).map_err(|_| {
        "session.secret must be valid hexadecimal (generate with: rs-auth generate-secret)"
            .to_string()
    })?);
    if decoded.len() < MIN_SECRET_BYTES {
        return Err("session.secret must decode to at least 32 bytes".to_string());
    }
    if let Some(&first) = decoded.first()
        && decoded.iter().all(|&b| b == first)
    {
        return Err("session.secret must not consist of identical repeated bytes".to_string());
    }

    Ok(Key::derive_from(&decoded))
}

fn validate_title(title: &str) -> Result<(), String> {
    if title.trim().is_empty() || title.chars().count() > 64 {
        return Err("server.title must be non-empty and at most 64 characters".to_string());
    }
    if title.chars().any(char::is_control) {
        return Err("server.title must not contain control characters".to_string());
    }
    if title.contains(':') {
        return Err(
            "server.title must not contain ':' (forbidden by TOTP otpauth:// issuer spec)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_portal_url(
    raw: &str,
    domain: &str,
    insecure_dev_mode: bool,
) -> Result<(String, String, String, bool), String> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("invalid server.portal_url '{raw}'"));
    }

    let parsed = Url::parse(raw).map_err(|e| format!("invalid server.portal_url '{raw}': {e}"))?;
    let scheme_ok = parsed.scheme() == "https" || (insecure_dev_mode && parsed.scheme() == "http");
    if !scheme_ok {
        return Err(format!(
            "server.portal_url '{raw}' must use https:// (unless insecure_dev_mode = true)"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("server.portal_url must not include userinfo".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("server.portal_url must not include a query or fragment".to_string());
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err("server.portal_url must be a root URL with no path".to_string());
    }

    let host = match parsed.host() {
        Some(Host::Domain(h)) => h.to_ascii_lowercase(),
        _ => return Err(format!("server.portal_url '{raw}' must use a domain host")),
    };
    if !host_within_domain(&host, domain) {
        return Err(format!(
            "server.portal_url host '{host}' must be within session.domain '{domain}'"
        ));
    }

    let portal_origin = parsed.origin().ascii_serialization();
    let has_custom_port = parsed.port().is_some();
    let normalized_url = parsed.as_str().trim_end_matches('/').to_string();
    Ok((normalized_url, host, portal_origin, has_custom_port))
}

fn compile_access_rules(
    raw_access: BTreeMap<String, RawAccessRule>,
    domain: &str,
    portal_host: &str,
) -> Result<AccessTable, String> {
    let mut exact = HashMap::new();
    let mut wildcards = HashMap::new();

    for (raw_key, rule) in raw_access {
        if raw_key.contains(':')
            || raw_key.contains('/')
            || raw_key.contains('?')
            || raw_key.contains('#')
        {
            return Err(format!(
                "access rule host '{raw_key}' must be a hostname or '*.domain' without scheme, port, or path"
            ));
        }

        let groups = validate_groups(&rule.groups, &format!("access rule '{raw_key}'"))?;
        if groups.is_empty() {
            return Err(format!(
                "access rule '{raw_key}' must specify at least one group"
            ));
        }

        if let Some(raw_parent) = raw_key.strip_prefix("*.") {
            if raw_parent.contains('*') {
                return Err(format!(
                    "access wildcard '{raw_key}' must be single-level (*.domain)"
                ));
            }
            let parent = normalize_host(raw_parent)
                .ok_or_else(|| format!("invalid access wildcard rule '{raw_key}'"))?;
            if !host_within_domain(&parent, domain) {
                return Err(format!(
                    "access rule '{raw_key}' must be within session.domain '{domain}'"
                ));
            }
            if wildcards.insert(parent, groups).is_some() {
                return Err(format!("duplicate access rule '{raw_key}'"));
            }
        } else {
            if raw_key.contains('*') {
                return Err(format!(
                    "access wildcard '{raw_key}' must be single-level (*.domain)"
                ));
            }
            let host = normalize_host(&raw_key)
                .ok_or_else(|| format!("invalid access host '{raw_key}'"))?;
            if host == portal_host {
                return Err(format!(
                    "access rule '{raw_key}' cannot match server.portal_url host '{portal_host}'"
                ));
            }
            if !host_within_domain(&host, domain) {
                return Err(format!(
                    "access rule '{raw_key}' must be within session.domain '{domain}'"
                ));
            }
            if exact.insert(host, groups).is_some() {
                return Err(format!("duplicate access rule '{raw_key}'"));
            }
        }
    }

    Ok(AccessTable::from_rules(exact, wildcards))
}

fn validate_groups(raw_groups: &[String], context: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw_groups.len());
    for g in raw_groups {
        if g.is_empty()
            || g.trim() != g
            || g.chars().count() > 128
            || g.contains(',')
            || g.chars().any(char::is_control)
        {
            return Err(format!("invalid group name '{g}' in {context}"));
        }
        out.push(g.clone());
    }
    Ok(out)
}

struct CompiledUsers {
    users: HashMap<String, User>,
    dummy_params: Argon2Params,
    warnings: Vec<String>,
}

fn compile_users(
    raw_users: BTreeMap<String, RawUser>,
    title: &str,
) -> Result<CompiledUsers, String> {
    let mut users = HashMap::with_capacity(raw_users.len());
    let mut warnings = Vec::new();
    let mut dummy_params = None;

    for (username, raw_user) in raw_users {
        validate_username(&username)?;

        if let Some(ref dn) = raw_user.display_name
            && (dn.trim().is_empty()
                || dn.chars().count() > 128
                || dn.chars().any(char::is_control))
        {
            return Err(format!("invalid display_name for user '{username}'"));
        }

        if let Some(ref email) = raw_user.email
            && (email.is_empty()
                || email.chars().count() > 254
                || email.chars().any(|c| c.is_whitespace() || c.is_control())
                || !email.contains('@'))
        {
            return Err(format!("invalid email for user '{username}'"));
        }

        let groups = validate_groups(&raw_user.groups, &format!("user '{username}'"))?;
        if groups.is_empty() {
            warnings.push(format!("user '{username}' belongs to zero groups"));
        }

        let params = crypto::validate_password_hash(&raw_user.password)
            .map_err(|e| format!("user '{username}': {e}"))?;
        if dummy_params.is_none() {
            dummy_params = Some(params);
        }

        let totp = match raw_user.totp_secret.as_ref() {
            Some(sec) => Some(
                crypto::build_totp(sec, &username, title)
                    .map_err(|e| format!("user '{username}': {e}"))?,
            ),
            None => None,
        };

        let session_version = raw_user
            .session_version
            .unwrap_or(DEFAULT_USER_SESSION_VERSION);
        let fingerprint = crypto::credential_fingerprint(
            &raw_user.password,
            raw_user.totp_secret.as_deref().map(String::as_str),
            session_version,
        );

        users.insert(
            username.clone(),
            User {
                username,
                display_name: raw_user.display_name,
                email: raw_user.email,
                groups,
                session_version,
                password_hash: raw_user.password,
                totp,
                fingerprint,
            },
        );
    }

    Ok(CompiledUsers {
        users,
        dummy_params: dummy_params.unwrap_or_default(),
        warnings,
    })
}

pub fn validate_username(username: &str) -> Result<(), String> {
    if username.is_empty() || username.len() > 64 {
        return Err("username must be 1..=64 ASCII characters".to_string());
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
    {
        return Err(format!(
            "username '{username}' contains disallowed characters (allowed: [a-zA-Z0-9._@-])"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Argon2Params, MIN_M_COST, hash_password_with_params};

    fn test_hash() -> String {
        hash_password_with_params(
            b"password123",
            Argon2Params {
                m_cost: MIN_M_COST,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap()
    }

    fn base_toml(extra: &str) -> String {
        let hash = test_hash();
        format!(
            r#"
[server]
address = "127.0.0.1:9091"
portal_url = "https://auth.example.com"
trusted_proxies = ["172.30.1.10/32"]

[session]
domain = "example.com"
secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[access."whoami.example.com"]
groups = ["admins"]

[users.alice]
groups = ["admins"]
password = '{hash}'
{extra}
"#
        )
    }

    #[test]
    fn duration_parser_checks_units_and_overflow() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("12h").unwrap(), Duration::from_secs(43_200));
        assert_eq!(
            parse_duration("7d").unwrap(),
            Duration::from_secs(7 * 86_400)
        );
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("-1m").is_err());
        assert!(parse_duration("10w").is_err());
        assert!(parse_duration("9999999999999999999d").is_err());
    }

    #[test]
    fn rejects_non_hex_or_short_or_repeated_secret() {
        let hash = test_hash();
        let make = |sec: &str| {
            format!(
                r#"
[server]
address = "127.0.0.1:9091"
portal_url = "https://auth.example.com"
trusted_proxies = ["127.0.0.1/32"]

[session]
domain = "example.com"
secret = "{sec}"

[users.alice]
groups = ["admins"]
password = '{hash}'
"#
            )
        };

        assert!(
            load_from_str(&make(
                "not-hex-but-long-enough-string-over-sixty-four-characters-abcdef1234"
            ))
            .is_err()
        );
        assert!(load_from_str(&make("0123456789abcdef")).is_err());
        assert!(load_from_str(&make(&"aa".repeat(32))).is_err());
    }

    #[test]
    fn rejects_colon_in_title_and_out_of_domain_access_and_portal_rule() {
        let cfg_colon = base_toml("").replace(
            "portal_url = \"https://auth.example.com\"",
            "portal_url = \"https://auth.example.com\"\ntitle = \"My:Portal\"",
        );
        assert!(load_from_str(&cfg_colon).is_err());

        let cfg_outside = format!(
            "{}\n[access.\"other.org\"]\ngroups = [\"admins\"]\n",
            base_toml("")
        );
        assert!(load_from_str(&cfg_outside).is_err());

        let cfg_portal = format!(
            "{}\n[access.\"auth.example.com\"]\ngroups = [\"admins\"]\n",
            base_toml("")
        );
        assert!(load_from_str(&cfg_portal).is_err());
    }

    #[test]
    fn address_only_loader_ignores_broken_other_sections() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            tmp.path(),
            "[server]\naddress = \"0.0.0.0:9091\"\n\n[users.broken\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(
            tmp.path(),
            "[server]\naddress = \"0.0.0.0:9091\"\n[session]\nsecret = \"placeholder\"\n",
        )
        .unwrap();
        assert_eq!(
            load_address_only(tmp.path()).unwrap(),
            "0.0.0.0:9091".parse::<SocketAddr>().unwrap()
        );
    }
}
