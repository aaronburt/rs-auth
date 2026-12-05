use std::sync::Arc;

use axum::extract::{Form, State};
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::AppState;
use crate::session::remaining_ttl;
use crate::ui::{LogoutTemplate, render_html};

#[derive(Deserialize)]
pub struct LogoutForm {
    csrf: String,
}

pub async fn show_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Ok((csrf, csrf_cookie)) = state.session.ensure_csrf_cookie(&headers) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };
    let tpl = LogoutTemplate {
        portal_title: &state.config.server.title,
        csrf: &csrf,
    };
    let mut res = render_html(StatusCode::OK, &tpl);
    if let Some(hv) = csrf_cookie {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

pub async fn submit_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    if !state.session.verify_csrf(&headers, &form.csrf) {
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }

    if let Ok(Some(claims)) = state.session.open_session_cookie(&headers) {
        state
            .revocation
            .revoke(claims.jti, remaining_ttl(claims.exp));
        tracing::info!(user = %claims.sub, "user signed out");
    }

    if let Ok(Some(mfa)) = state.session.open_mfa_cookie(&headers) {
        state.revocation.revoke(mfa.jti, remaining_ttl(mfa.exp));
    }

    let mut res = (
        StatusCode::SEE_OTHER,
        [(LOCATION, HeaderValue::from_static("/login"))],
    )
        .into_response();
    if let Ok(hv) = state.session.clear_session_cookie() {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    if let Ok(hv) = state.session.clear_mfa_cookie() {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}
