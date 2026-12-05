use std::collections::HashMap;

use axum::http::{HeaderName, HeaderValue};

#[derive(Debug, Clone)]
pub struct User {
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub session_version: u32,
    pub password_hash: String,
    pub totp: Option<totp_rs::Totp>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default)]
pub struct AccessTable {
    exact: HashMap<String, Vec<String>>,
    wildcards: HashMap<String, Vec<String>>,
}

impl AccessTable {
    pub fn from_rules(
        exact: HashMap<String, Vec<String>>,
        wildcards: HashMap<String, Vec<String>>,
    ) -> Self {
        Self { exact, wildcards }
    }

    pub fn is_allowed(&self, host: &str, user_groups: &[String]) -> bool {
        if let Some(allowed_groups) = self.exact.get(host) {
            return has_matching_group(user_groups, allowed_groups);
        }
        if let Some((_, parent)) = host.split_once('.')
            && let Some(allowed_groups) = self.wildcards.get(parent)
        {
            return has_matching_group(user_groups, allowed_groups);
        }
        false
    }

    pub fn rule_count(&self) -> usize {
        self.exact.len() + self.wildcards.len()
    }

    pub fn referenced_groups(&self) -> impl Iterator<Item = &str> {
        self.exact
            .values()
            .chain(self.wildcards.values())
            .flat_map(|groups| groups.iter().map(String::as_str))
    }
}

fn has_matching_group(user_groups: &[String], allowed_groups: &[String]) -> bool {
    user_groups
        .iter()
        .any(|ug| allowed_groups.iter().any(|ag| ag == ug))
}

pub fn normalize_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, ',' | '/' | '\\' | '?' | '#' | '@')
        })
    {
        return None;
    }

    let host_only = if raw.starts_with('[') {
        let close_idx = raw.find(']')?;
        let after_bracket = raw.get(close_idx.checked_add(1)?..)?;
        if !after_bracket.is_empty() {
            let port_str = after_bracket.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        raw.get(..=close_idx)?
    } else if let Some((host_part, port_str)) = raw.rsplit_once(':') {
        if host_part.is_empty() || host_part.contains(':') {
            return None;
        }
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if port_str.parse::<u16>().is_err() {
            return None;
        }
        host_part
    } else {
        raw
    };

    if host_only.is_empty() || host_only.starts_with('.') || host_only.ends_with('.') {
        return None;
    }
    if !host_only.starts_with('[') && host_only.split('.').any(|label| label.is_empty()) {
        return None;
    }

    Some(host_only.to_ascii_lowercase())
}

pub fn host_within_domain(host: &str, domain: &str) -> bool {
    let host_lc = host.to_ascii_lowercase();
    let domain_lc = domain.to_ascii_lowercase();
    if host_lc.is_empty()
        || domain_lc.is_empty()
        || host_lc.ends_with('.')
        || domain_lc.ends_with('.')
    {
        return false;
    }
    if host_lc == domain_lc {
        return true;
    }
    host_lc
        .strip_suffix(domain_lc.as_str())
        .is_some_and(|prefix| prefix.ends_with('.'))
}

pub fn identity_headers(user: &User) -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = Vec::with_capacity(4);
    if let Ok(val) = HeaderValue::try_from(user.username.as_str()) {
        headers.push((HeaderName::from_static("remote-user"), val));
    }
    let groups_joined = user.groups.join(",");
    if let Ok(val) = HeaderValue::try_from(groups_joined.as_str()) {
        headers.push((HeaderName::from_static("remote-groups"), val));
    }
    if let Some(ref email) = user.email
        && let Ok(val) = HeaderValue::try_from(email.as_str())
    {
        headers.push((HeaderName::from_static("remote-email"), val));
    }
    let display = user
        .display_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(user.username.as_str());
    if let Ok(val) = HeaderValue::try_from(display) {
        headers.push((HeaderName::from_static("remote-name"), val));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_normalization_strips_valid_ports_and_rejects_malformed() {
        assert_eq!(
            normalize_host("App.Example.COM:443").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(normalize_host("[::1]:8080").as_deref(), Some("[::1]"));
        assert_eq!(normalize_host("app.example.com."), None);
        assert_eq!(normalize_host("app.example.com:99999"), None);
        assert_eq!(normalize_host("a.example.com, b.example.com"), None);
        assert_eq!(normalize_host("a..example.com"), None);
    }

    #[test]
    fn domain_containment_is_label_aligned() {
        assert!(host_within_domain("example.com", "example.com"));
        assert!(host_within_domain("app.example.com", "example.com"));
        assert!(host_within_domain("a.b.example.com", "example.com"));
        assert!(!host_within_domain("badexample.com", "example.com"));
        assert!(!host_within_domain("app.example.com.", "example.com"));
    }

    #[test]
    fn exact_rule_beats_single_level_wildcard() {
        let mut exact = HashMap::new();
        exact.insert(
            "special.admin.example.com".to_string(),
            vec!["ops".to_string()],
        );
        let mut wildcards = HashMap::new();
        wildcards.insert("admin.example.com".to_string(), vec!["admins".to_string()]);

        let table = AccessTable::from_rules(exact, wildcards);
        let admins = vec!["admins".to_string()];
        let ops = vec!["ops".to_string()];

        assert!(table.is_allowed("grafana.admin.example.com", &admins));
        assert!(!table.is_allowed("deep.sub.admin.example.com", &admins));
        assert!(table.is_allowed("special.admin.example.com", &ops));
        assert!(!table.is_allowed("special.admin.example.com", &admins));
    }
}
