use std::sync::Arc;

use axum::extract::{Form, Query, State};
use axum::http::header::{LOCATION, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AppState;
use crate::access::User;
use crate::crypto::{self, VerifyBusy};
use crate::net::validate_redirect;
use crate::session::{MfaChallenge, SessionClaims, remaining_ttl};
use crate::ui::{LoginTemplate, MfaTemplate, SignedInTemplate, render_html};

#[derive(Deserialize)]
pub struct LoginQuery {
    rd: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: Zeroizing<String>,
    csrf: String,
    rd: Option<String>,
}

#[derive(Deserialize)]
pub struct MfaForm {
    code: String,
    csrf: String,
}

pub async fn index(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some((user, _)) = active_authenticated_user(&state, &headers) {
        if let Some(target) = state.config.server.default_redirect_url.as_deref() {
            return see_other(target);
        }
        return render_signed_in(&state, user);
    }
    see_other("/login")
}

pub async fn show_login(
    State(state): State<Arc<AppState>>,
    Query(query): Query<LoginQuery>,
    headers: HeaderMap,
) -> Response {
    let rd = query
        .rd
        .as_deref()
        .and_then(|r| validate_redirect(r, &state.config));

    if let Some((user, _)) = active_authenticated_user(&state, &headers) {
        if let Some(target) = rd
            .as_deref()
            .or(state.config.server.default_redirect_url.as_deref())
        {
            return see_other(target);
        }
        return render_signed_in(&state, user);
    }

    let Ok((csrf, csrf_cookie)) = state.session.ensure_csrf_cookie(&headers) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };
    let tpl = LoginTemplate {
        portal_title: &state.config.server.title,
        csrf: &csrf,
        rd: rd.as_deref(),
        username: "",
        error: None,
    };
    let mut res = render_html(StatusCode::OK, &tpl);
    if let Some(hv) = csrf_cookie {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

pub async fn submit_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if !state.session.verify_csrf(&headers, &form.csrf) {
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }

    let rd = form
        .rd
        .as_deref()
        .and_then(|r| validate_redirect(r, &state.config));
    let username = form.username.as_str();
    let user = state.config.users.get(username);
    let is_known = user.is_some();

    if state.lockout.is_locked_now(username, is_known) {
        tracing::warn!(username = %username, "login attempt blocked by account lockout");
        let tpl = LoginTemplate {
            portal_title: &state.config.server.title,
            csrf: &form.csrf,
            rd: rd.as_deref(),
            username,
            error: Some("Too many failed attempts. Try again later."),
        };
        return render_html(StatusCode::TOO_MANY_REQUESTS, &tpl);
    }

    let verified = match state
        .verifier
        .verify_password(user.map(|u| u.password_hash.as_str()), form.password)
        .await
    {
        Ok(matched) => matched,
        Err(VerifyBusy) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(RETRY_AFTER, "5")],
                "authentication service busy\n",
            )
                .into_response();
        }
    };

    if !verified {
        state.lockout.record_failure_now(username, is_known);
        tracing::warn!(username = %username, known_user = is_known, "failed password login");
        let tpl = LoginTemplate {
            portal_title: &state.config.server.title,
            csrf: &form.csrf,
            rd: rd.as_deref(),
            username,
            error: Some("Invalid username or password."),
        };
        return render_html(StatusCode::UNAUTHORIZED, &tpl);
    }

    let Some(user) = user else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };

    if user.totp.is_some() {
        let Ok(mfa_hv) = state
            .session
            .create_mfa_cookie(&user.username, &user.fingerprint, rd)
        else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
        };
        let mut res = see_other("/mfa");
        res.headers_mut().append(SET_COOKIE, mfa_hv);
        return res;
    }

    revoke_prior_session(&state, &headers);
    state.lockout.clear(&user.username);

    let Ok((sess_hv, _, _)) = state
        .session
        .create_session_cookie(&user.username, &user.fingerprint)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };
    let Ok(clear_mfa_hv) = state.session.clear_mfa_cookie() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };

    tracing::info!(user = %user.username, "user signed in");
    let target = rd
        .as_deref()
        .or(state.config.server.default_redirect_url.as_deref())
        .unwrap_or("/");
    let mut res = see_other(target);
    res.headers_mut().append(SET_COOKIE, sess_hv);
    res.headers_mut().append(SET_COOKIE, clear_mfa_hv);
    res
}

pub async fn show_mfa(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if valid_mfa_challenge(&state, &headers).is_none() {
        return redirect_to_login_clearing_mfa(&state);
    }

    let Ok((csrf, csrf_cookie)) = state.session.ensure_csrf_cookie(&headers) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };
    let tpl = MfaTemplate {
        portal_title: &state.config.server.title,
        csrf: &csrf,
        error: None,
    };
    let mut res = render_html(StatusCode::OK, &tpl);
    if let Some(hv) = csrf_cookie {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

pub async fn submit_mfa(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<MfaForm>,
) -> Response {
    if !state.session.verify_csrf(&headers, &form.csrf) {
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }

    let Some((user, totp, challenge)) = valid_mfa_challenge(&state, &headers) else {
        return redirect_to_login_clearing_mfa(&state);
    };

    if state.lockout.is_locked_now(&user.username, true) {
        tracing::warn!(user = %user.username, "TOTP attempt blocked by account lockout");
        state
            .revocation
            .revoke(challenge.jti, remaining_ttl(challenge.exp));
        return mfa_locked_response(&state, &form.csrf);
    }

    let valid_code = crypto::verify_totp(totp, &form.code)
        .is_some_and(|step| state.totp_replay.check_and_record(&user.username, step));

    if !valid_code {
        state.lockout.record_failure_now(&user.username, true);
        tracing::warn!(user = %user.username, "failed or replayed TOTP verification");
        if state.lockout.is_locked_now(&user.username, true) {
            state
                .revocation
                .revoke(challenge.jti, remaining_ttl(challenge.exp));
            return mfa_locked_response(&state, &form.csrf);
        }
        let tpl = MfaTemplate {
            portal_title: &state.config.server.title,
            csrf: &form.csrf,
            error: Some("Invalid or already used authentication code."),
        };
        return render_html(StatusCode::UNAUTHORIZED, &tpl);
    }

    state
        .revocation
        .revoke(challenge.jti, remaining_ttl(challenge.exp));
    revoke_prior_session(&state, &headers);
    state.lockout.clear(&user.username);

    let Ok((sess_hv, _, _)) = state
        .session
        .create_session_cookie(&user.username, &user.fingerprint)
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };
    let Ok(clear_mfa_hv) = state.session.clear_mfa_cookie() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    };

    tracing::info!(user = %user.username, "user signed in with TOTP");
    let target = challenge
        .rd
        .as_deref()
        .and_then(|r| validate_redirect(r, &state.config))
        .or_else(|| state.config.server.default_redirect_url.clone());
    let mut res = see_other(target.as_deref().unwrap_or("/"));
    res.headers_mut().append(SET_COOKIE, sess_hv);
    res.headers_mut().append(SET_COOKIE, clear_mfa_hv);
    res
}

fn active_authenticated_user<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Option<(&'a User, SessionClaims)> {
    let claims = state.session.open_session_cookie(headers).ok()??;
    if state.revocation.is_revoked(&claims.jti) {
        return None;
    }
    let user = state.config.users.get(&claims.sub)?;
    if user.fingerprint != claims.fp {
        return None;
    }
    Some((user, claims))
}

fn valid_mfa_challenge<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Option<(&'a User, &'a totp_rs::Totp, MfaChallenge)> {
    let challenge = state.session.open_mfa_cookie(headers).ok()??;
    if state.revocation.is_revoked(&challenge.jti) {
        return None;
    }
    let user = state.config.users.get(&challenge.sub)?;
    if user.fingerprint != challenge.fp {
        return None;
    }
    let totp = user.totp.as_ref()?;
    Some((user, totp, challenge))
}

fn revoke_prior_session(state: &AppState, headers: &HeaderMap) {
    if let Some((_, prior)) = active_authenticated_user(state, headers) {
        state.revocation.revoke(prior.jti, remaining_ttl(prior.exp));
    }
}

fn redirect_to_login_clearing_mfa(state: &AppState) -> Response {
    let mut res = see_other("/login");
    if let Ok(hv) = state.session.clear_mfa_cookie() {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

fn mfa_locked_response(state: &AppState, csrf: &str) -> Response {
    let tpl = MfaTemplate {
        portal_title: &state.config.server.title,
        csrf,
        error: Some("Too many failed attempts. Try again later."),
    };
    let mut res = render_html(StatusCode::TOO_MANY_REQUESTS, &tpl);
    if let Ok(hv) = state.session.clear_mfa_cookie() {
        res.headers_mut().append(SET_COOKIE, hv);
    }
    res
}

fn render_signed_in(state: &AppState, user: &User) -> Response {
    let display_name = user
        .display_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(user.username.as_str());
    let tpl = SignedInTemplate {
        portal_title: &state.config.server.title,
        username: &user.username,
        display_name,
    };
    render_html(StatusCode::OK, &tpl)
}

fn see_other(location: &str) -> Response {
    match HeaderValue::try_from(location) {
        Ok(hv) => (StatusCode::SEE_OTHER, [(LOCATION, hv)]).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect\n").into_response(),
    }
}
