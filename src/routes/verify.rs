use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::header::{COOKIE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use url::Url;

use crate::AppState;
use crate::access::{identity_headers, normalize_host};
use crate::net::{is_trusted_proxy, reconstruct_forwarded_url, single_header, wants_redirect};
use crate::session::strip_auth_cookies;
use crate::ui::{ForbiddenTemplate, render_html};

pub async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_trusted_proxy(peer.ip(), &state.config.server.trusted_proxies) {
        tracing::warn!(peer = %peer.ip(), "rejected /api/verify from untrusted peer");
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }

    let Ok(fwd_method) = required_token_header(&headers, "x-forwarded-method") else {
        return (StatusCode::BAD_REQUEST, "bad request\n").into_response();
    };
    let Ok(fwd_uri) = required_single_header(&headers, "x-forwarded-uri") else {
        return (StatusCode::BAD_REQUEST, "bad request\n").into_response();
    };
    let Ok(fwd_host) = required_token_header(&headers, "x-forwarded-host") else {
        return (StatusCode::BAD_REQUEST, "bad request\n").into_response();
    };
    let Ok(fwd_proto) = required_token_header(&headers, "x-forwarded-proto") else {
        return (StatusCode::BAD_REQUEST, "bad request\n").into_response();
    };

    let claims = match state.session.open_session_cookie(&headers) {
        Ok(claims) => claims,
        Err(_) => return (StatusCode::BAD_REQUEST, "bad request\n").into_response(),
    };

    let authenticated_user = claims.and_then(|c| {
        if state.revocation.is_revoked(&c.jti) {
            return None;
        }
        let user = state.config.users.get(&c.sub)?;
        if user.fingerprint != c.fp {
            return None;
        }
        Some(user)
    });

    let Some(user) = authenticated_user else {
        if wants_redirect(&headers, fwd_method) {
            let location = build_login_redirect(&state, fwd_proto, fwd_host, fwd_uri);
            return match HeaderValue::try_from(location) {
                Ok(hv) => (StatusCode::FOUND, [(LOCATION, hv)]).into_response(),
                Err(_) => (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response(),
            };
        }
        return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
    };

    let Some(norm_host) = normalize_host(fwd_host) else {
        return (StatusCode::BAD_REQUEST, "bad request\n").into_response();
    };

    if norm_host == state.config.server.portal_host
        || !state.config.access.is_allowed(&norm_host, &user.groups)
    {
        tracing::warn!(user = %user.username, host = %norm_host, "access denied");
        if wants_redirect(&headers, fwd_method) {
            let tpl = ForbiddenTemplate {
                portal_title: &state.config.server.title,
                portal_url: &state.config.server.portal_url,
                username: &user.username,
                host: &norm_host,
            };
            return render_html(StatusCode::FORBIDDEN, &tpl);
        }
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }

    let mut res = (StatusCode::OK, "").into_response();
    let res_headers = res.headers_mut();
    for (name, value) in identity_headers(user) {
        res_headers.insert(name, value);
    }

    if let Some(stripped) = strip_auth_cookies(&headers, &state.session.auth_cookie_names())
        && let Ok(hv) = HeaderValue::try_from(stripped)
    {
        res_headers.insert(COOKIE, hv);
    }

    res
}

fn required_single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ()> {
    let val = single_header(headers, name)
        .map_err(|_| ())?
        .ok_or(())?
        .trim();
    if val.is_empty() {
        return Err(());
    }
    Ok(val)
}

fn required_token_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ()> {
    let val = required_single_header(headers, name)?;
    if val.contains(',') {
        return Err(());
    }
    Ok(val)
}

fn build_login_redirect(state: &AppState, proto: &str, host: &str, uri: &str) -> String {
    let base = format!("{}/login", state.config.server.portal_url);
    let Ok(mut url) = Url::parse(&base) else {
        return base;
    };
    if let Some(rd) = reconstruct_forwarded_url(proto, host, uri, &state.config) {
        url.query_pairs_mut().append_pair("rd", &rd);
    }
    url.to_string()
}
