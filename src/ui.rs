use std::sync::Arc;

use askama::Template;
use axum::extract::{Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};

use crate::AppState;
use crate::config::Config;

const STYLE_CSS: &str = include_str!("../templates/style.css");

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate<'a> {
    pub portal_title: &'a str,
    pub csrf: &'a str,
    pub rd: Option<&'a str>,
    pub username: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "mfa.html")]
pub struct MfaTemplate<'a> {
    pub portal_title: &'a str,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "logout.html")]
pub struct LogoutTemplate<'a> {
    pub portal_title: &'a str,
    pub csrf: &'a str,
}

#[derive(Template)]
#[template(path = "signed_in.html")]
pub struct SignedInTemplate<'a> {
    pub portal_title: &'a str,
    pub username: &'a str,
    pub display_name: &'a str,
}

#[derive(Template)]
#[template(path = "forbidden.html")]
pub struct ForbiddenTemplate<'a> {
    pub portal_title: &'a str,
    pub portal_url: &'a str,
    pub username: &'a str,
    pub host: &'a str,
}

#[derive(Debug, Clone)]
pub struct SecurityHeaders {
    pub portal_csp: HeaderValue,
    pub verify_csp: HeaderValue,
}

impl SecurityHeaders {
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let domain = &config.session.domain;
        let form_action = if config.server.insecure_dev_mode {
            format!(
                "'self' https://{domain}:* https://*.{domain}:* http://{domain}:* http://*.{domain}:*"
            )
        } else if config.server.portal_has_custom_port {
            format!("'self' https://{domain}:* https://*.{domain}:*")
        } else {
            format!("'self' https://{domain} https://*.{domain}")
        };

        let portal_csp_str = format!(
            "default-src 'none'; style-src 'self'; script-src 'none'; form-action {form_action}; frame-ancestors 'none'; base-uri 'none'"
        );
        let verify_csp_str = format!(
            "default-src 'none'; style-src {}; script-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
            config.server.portal_origin
        );

        let portal_csp = HeaderValue::try_from(portal_csp_str)
            .map_err(|e| format!("invalid portal CSP header: {e}"))?;
        let verify_csp = HeaderValue::try_from(verify_csp_str)
            .map_err(|e| format!("invalid verify CSP header: {e}"))?;

        Ok(Self {
            portal_csp,
            verify_csp,
        })
    }
}

pub fn render_html<T: Template>(status: StatusCode, tpl: &T) -> Response {
    match tpl.render() {
        Ok(body) => (status, Html(body)).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to render HTML template");
            (StatusCode::INTERNAL_SERVER_ERROR, "template render error\n").into_response()
        }
    }
}

pub async fn stylesheet() -> Response {
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("text/css; charset=utf-8"),
            ),
            (
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ),
        ],
        STYLE_CSS,
    )
        .into_response()
}

pub async fn security_headers_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_verify = path == "/api/verify";
    let is_css = path == "/style.css";

    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        if is_verify {
            state.security_headers.verify_csp.clone()
        } else {
            state.security_headers.portal_csp.clone()
        },
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if !is_css {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    res
}
