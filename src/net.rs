use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;
use url::{Host, Url};

use crate::access::host_within_domain;
use crate::config::Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadHeader;

pub fn is_trusted_proxy(peer: IpAddr, trusted: &[IpNet]) -> bool {
    let normalized = match peer {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    trusted.iter().any(|net| net.contains(&normalized))
}

pub fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, BadHeader> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(BadHeader);
    }
    let val = first.to_str().map_err(|_| BadHeader)?;
    if val.chars().any(char::is_control) {
        return Err(BadHeader);
    }
    Ok(Some(val))
}

pub fn validate_redirect(raw: &str, config: &Config) -> Option<String> {
    validate_redirect_with_policy(
        raw,
        &config.session.domain,
        &config.server.portal_origin,
        config.server.insecure_dev_mode,
    )
}

pub fn validate_redirect_with_policy(
    raw: &str,
    domain: &str,
    portal_origin: &str,
    insecure_dev_mode: bool,
) -> Option<String> {
    if raw.is_empty() || raw.len() > 2048 || raw.contains('\\') || raw.chars().any(char::is_control)
    {
        return None;
    }

    let parsed = Url::parse(raw).ok()?;
    let scheme_ok = parsed.scheme() == "https" || (insecure_dev_mode && parsed.scheme() == "http");
    if !scheme_ok {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }

    let host = match parsed.host()? {
        Host::Domain(h) => h,
        _ => return None,
    };
    if !host_within_domain(host, domain) {
        return None;
    }

    if parsed
        .origin()
        .ascii_serialization()
        .eq_ignore_ascii_case(portal_origin)
    {
        return None;
    }

    Some(parsed.to_string())
}

pub fn wants_redirect(headers: &HeaderMap, forwarded_method: &str) -> bool {
    if !forwarded_method.eq_ignore_ascii_case("GET")
        && !forwarded_method.eq_ignore_ascii_case("HEAD")
    {
        return false;
    }

    if let Some(sec_fetch_mode) = headers.get("sec-fetch-mode") {
        return sec_fetch_mode
            .to_str()
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("navigate"));
    }

    if headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("XMLHttpRequest"))
    {
        return false;
    }

    if headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
    {
        return false;
    }

    headers.get_all("accept").iter().any(|val| {
        val.to_str().ok().is_some_and(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml+xml")
        })
    })
}

pub fn reconstruct_forwarded_url(
    proto: &str,
    host: &str,
    uri: &str,
    config: &Config,
) -> Option<String> {
    let proto_lc = proto.trim().to_ascii_lowercase();
    let proto_ok = proto_lc == "https" || (config.server.insecure_dev_mode && proto_lc == "http");
    if !proto_ok {
        return None;
    }
    if host.is_empty()
        || host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, ',' | '/' | '\\' | '?' | '#' | '@')
        })
    {
        return None;
    }
    if !uri.starts_with('/') || uri.starts_with("//") || uri.starts_with("/\\") {
        return None;
    }

    let candidate = format!("{proto_lc}://{host}{uri}");
    validate_redirect(&candidate, config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn trusted_proxy_handles_ipv4_mapped_ipv6() {
        let nets = vec!["172.30.1.10/32".parse::<IpNet>().unwrap()];
        let mapped: IpAddr = "::ffff:172.30.1.10".parse().unwrap();
        let other: IpAddr = "::ffff:172.30.1.11".parse().unwrap();
        assert!(is_trusted_proxy(mapped, &nets));
        assert!(!is_trusted_proxy(other, &nets));
    }

    #[test]
    fn redirect_validation_blocks_open_redirects_and_portal_loops() {
        let domain = "example.com";
        let portal = "https://auth.example.com";

        assert_eq!(
            validate_redirect_with_policy(
                "https://app.example.com/path?a=1",
                domain,
                portal,
                false
            )
            .as_deref(),
            Some("https://app.example.com/path?a=1")
        );
        assert_eq!(
            validate_redirect_with_policy("https://evil.com/", domain, portal, false),
            None
        );
        assert_eq!(
            validate_redirect_with_policy("https://badexample.com/", domain, portal, false),
            None
        );
        assert_eq!(
            validate_redirect_with_policy("https://auth.example.com/login", domain, portal, false),
            None
        );
        assert_eq!(
            validate_redirect_with_policy("https://auth.example.com:443/", domain, portal, false),
            None
        );
        assert_eq!(
            validate_redirect_with_policy("http://app.example.com/", domain, portal, false),
            None
        );
        assert_eq!(
            validate_redirect_with_policy(
                "https://user:pass@app.example.com/",
                domain,
                portal,
                false
            ),
            None
        );
    }

    #[test]
    fn browser_vs_api_heuristic() {
        let mut h = HeaderMap::new();
        h.insert(
            "accept",
            HeaderValue::from_static("text/html,application/xhtml+xml"),
        );
        assert!(wants_redirect(&h, "GET"));
        assert!(wants_redirect(&h, "HEAD"));
        assert!(!wants_redirect(&h, "POST"));

        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        assert!(!wants_redirect(&h, "GET"));

        h.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        assert!(wants_redirect(&h, "GET"));

        let mut curl_headers = HeaderMap::new();
        curl_headers.insert("accept", HeaderValue::from_static("*/*"));
        assert!(!wants_redirect(&curl_headers, "GET"));
    }
}
