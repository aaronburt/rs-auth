use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rs_auth::config::load_from_str;
use rs_auth::crypto::{Argon2Params, MIN_M_COST, generate_totp, hash_password_with_params};
use rs_auth::{AppState, build_router};
use tower::ServiceExt;

const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fast_hash(pw: &str) -> String {
    hash_password_with_params(
        pw.as_bytes(),
        Argon2Params {
            m_cost: MIN_M_COST,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap()
}

fn build_app(totp_b32: Option<&str>, user_ver: u32, global_ver: u32, pw_hash: &str) -> Router {
    let totp_line = totp_b32
        .map(|s| format!("totp_secret = \"{s}\""))
        .unwrap_or_default();
    let cfg = format!(
        r#"
[server]
address = "127.0.0.1:9091"
portal_url = "https://auth.example.com"
trusted_proxies = ["172.30.1.10/32"]

[session]
domain = "example.com"
version = {global_ver}
secret = "{TEST_SECRET}"

[access."whoami.example.com"]
groups = ["users"]

[users.alice]
display_name = "Alice"
email = "alice@example.com"
groups = ["users"]
session_version = {user_ver}
password = '{pw_hash}'
{totp_line}
"#
    );
    let loaded = load_from_str(&cfg).unwrap();
    let state = Arc::new(AppState::from_config(loaded.config).unwrap());
    build_router(state)
}

async fn body_text(res: axum::response::Response) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn extract_cookie_pair(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(SET_COOKIE) {
        let s = hv.to_str().unwrap();
        let first = s.split(';').next().unwrap().trim();
        if let Some((n, _)) = first.split_once('=')
            && n == name
        {
            return Some(first.to_string());
        }
    }
    None
}

fn extract_set_cookie_line(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(SET_COOKIE) {
        let s = hv.to_str().unwrap();
        let first = s.split(';').next().unwrap().trim();
        if let Some((n, _)) = first.split_once('=')
            && n == name
        {
            return Some(s.to_string());
        }
    }
    None
}

fn extract_csrf_value(html: &str) -> String {
    html.split_once("name=\"csrf\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
        .to_string()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn verify_request(app: &Router, cookie_header: Option<&str>) -> axum::response::Response {
    let mut builder = Request::builder()
        .uri("/api/verify")
        .header("x-forwarded-method", "GET")
        .header("x-forwarded-uri", "/")
        .header("x-forwarded-host", "whoami.example.com")
        .header("x-forwarded-proto", "https");
    if let Some(c) = cookie_header {
        builder = builder.header(COOKIE, c);
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(
        "172.30.1.10:50000".parse::<SocketAddr>().unwrap(),
    ));
    app.clone().oneshot(req).await.unwrap()
}

#[tokio::test]
async fn password_only_login_and_logout_revocation() {
    let pw_hash = fast_hash("hunter2");
    let app = build_app(None, 1, 1, &pw_hash);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login?rd=https%3A%2F%2Fwhoami.example.com%2Fapp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csrf_cookie = extract_cookie_pair(res.headers(), "__Host-rs_auth_csrf").unwrap();
    let html = body_text(res).await;
    let csrf_token = extract_csrf_value(&html);

    let form_body = format!(
        "username=alice&password=hunter2&csrf={}&rd={}",
        csrf_token,
        url_encode("https://whoami.example.com/app")
    );
    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        login_res.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "https://whoami.example.com/app"
    );

    let sess_line = extract_set_cookie_line(login_res.headers(), "rs_auth_session").unwrap();
    assert!(sess_line.contains("HttpOnly"));
    assert!(sess_line.contains("Secure"));
    assert!(sess_line.contains("SameSite=Lax"));
    assert!(sess_line.contains("Domain=example.com"));
    assert!(sess_line.contains("Max-Age=43200"));

    let sess_cookie = extract_cookie_pair(login_res.headers(), "rs_auth_session").unwrap();
    let ok_verify = verify_request(&app, Some(&sess_cookie)).await;
    assert_eq!(ok_verify.status(), StatusCode::OK);

    let logout_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/logout")
                .header(COOKIE, format!("{csrf_cookie}; {sess_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_page.status(), StatusCode::OK);

    let logout_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("{csrf_cookie}; {sess_cookie}"))
                .body(Body::from(format!("csrf={csrf_token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        logout_res
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/login"
    );
    let cleared_sess = extract_set_cookie_line(logout_res.headers(), "rs_auth_session").unwrap();
    assert!(cleared_sess.contains("Max-Age=0"));

    let after_logout = verify_request(&app, Some(&sess_cookie)).await;
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn two_step_totp_login_replay_and_single_use_mfa_jti() {
    let pw_hash = fast_hash("hunter2");
    let (totp_b32, _) = generate_totp("alice", "rs-auth").unwrap();
    let totp = rs_auth::crypto::build_totp(&totp_b32, "alice", "rs-auth").unwrap();
    let app = build_app(Some(&totp_b32), 1, 1, &pw_hash);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login?rd=https%3A%2F%2Fwhoami.example.com%2F")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(res.headers(), "__Host-rs_auth_csrf").unwrap();
    let csrf_token = extract_csrf_value(&body_text(res).await);

    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=hunter2&csrf={csrf_token}&rd={}",
                    url_encode("https://whoami.example.com/")
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(login_res.headers().get(LOCATION).unwrap(), "/mfa");
    assert!(extract_cookie_pair(login_res.headers(), "rs_auth_session").is_none());

    let mfa_line = extract_set_cookie_line(login_res.headers(), "__Host-rs_auth_mfa").unwrap();
    assert!(!mfa_line.contains("Domain="));
    assert!(mfa_line.contains("Max-Age=300"));
    let mfa_cookie = extract_cookie_pair(login_res.headers(), "__Host-rs_auth_mfa").unwrap();

    let (_, mfa_cipher) = mfa_cookie.split_once('=').unwrap();
    let swapped = verify_request(&app, Some(&format!("rs_auth_session={mfa_cipher}"))).await;
    assert_eq!(swapped.status(), StatusCode::UNAUTHORIZED);

    let mfa_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mfa")
                .header(COOKIE, format!("{csrf_cookie}; {mfa_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_get.status(), StatusCode::OK);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = totp.generate(now).to_string();

    let mfa_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mfa")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("{csrf_cookie}; {mfa_cookie}"))
                .body(Body::from(format!("code={code}&csrf={csrf_token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_post.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        mfa_post.headers().get(LOCATION).unwrap(),
        "https://whoami.example.com/"
    );

    let sess_cookie = extract_cookie_pair(mfa_post.headers(), "rs_auth_session").unwrap();
    assert_eq!(
        verify_request(&app, Some(&sess_cookie)).await.status(),
        StatusCode::OK
    );

    let next_code = totp.generate(now + 30).to_string();
    let replay_mfa = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mfa")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("{csrf_cookie}; {mfa_cookie}"))
                .body(Body::from(format!("code={next_code}&csrf={csrf_token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_mfa.status(), StatusCode::SEE_OTHER);
    assert_eq!(replay_mfa.headers().get(LOCATION).unwrap(), "/login");

    let login2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=hunter2&csrf={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let mfa_cookie2 = extract_cookie_pair(login2.headers(), "__Host-rs_auth_mfa").unwrap();
    let replay_code = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mfa")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("{csrf_cookie}; {mfa_cookie2}"))
                .body(Body::from(format!("code={code}&csrf={csrf_token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_code.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn credential_fingerprint_and_global_version_invalidate_cookies() {
    let pw1 = fast_hash("hunter2");
    let pw2 = fast_hash("new-password");
    let (totp1, _) = generate_totp("alice", "rs-auth").unwrap();
    let (totp2, _) = generate_totp("alice", "rs-auth").unwrap();

    let app_v1 = build_app(None, 1, 1, &pw1);
    let login_page = app_v1
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(login_page.headers(), "__Host-rs_auth_csrf").unwrap();
    let csrf_token = extract_csrf_value(&body_text(login_page).await);

    let login_res = app_v1
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=hunter2&csrf={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let sess_cookie = extract_cookie_pair(login_res.headers(), "rs_auth_session").unwrap();
    assert_eq!(
        verify_request(&app_v1, Some(&sess_cookie)).await.status(),
        StatusCode::OK
    );

    let app_pw_changed = build_app(None, 1, 1, &pw2);
    assert_eq!(
        verify_request(&app_pw_changed, Some(&sess_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let app_user_bumped = build_app(None, 2, 1, &pw1);
    assert_eq!(
        verify_request(&app_user_bumped, Some(&sess_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let app_global_bumped = build_app(None, 1, 2, &pw1);
    assert_eq!(
        verify_request(&app_global_bumped, Some(&sess_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let app_totp1 = build_app(Some(&totp1), 1, 1, &pw1);
    let mfa_login = app_totp1
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=hunter2&csrf={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let mfa_cookie = extract_cookie_pair(mfa_login.headers(), "__Host-rs_auth_mfa").unwrap();

    let app_totp2 = build_app(Some(&totp2), 1, 1, &pw1);
    let mfa_get_totp2 = app_totp2
        .oneshot(
            Request::builder()
                .uri("/mfa")
                .header(COOKIE, &mfa_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_get_totp2.status(), StatusCode::SEE_OTHER);
    assert_eq!(mfa_get_totp2.headers().get(LOCATION).unwrap(), "/login");

    let app_totp1_v2 = build_app(Some(&totp1), 1, 2, &pw1);
    let mfa_get_v2 = app_totp1_v2
        .oneshot(
            Request::builder()
                .uri("/mfa")
                .header(COOKIE, &mfa_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_get_v2.status(), StatusCode::SEE_OTHER);
    assert_eq!(mfa_get_v2.headers().get(LOCATION).unwrap(), "/login");
}

#[tokio::test]
async fn relogin_revokes_prior_session_jti() {
    let pw_hash = fast_hash("hunter2");
    let app = build_app(None, 1, 1, &pw_hash);

    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(page.headers(), "__Host-rs_auth_csrf").unwrap();
    let csrf_token = extract_csrf_value(&body_text(page).await);

    let login1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=hunter2&csrf={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let sess1 = extract_cookie_pair(login1.headers(), "rs_auth_session").unwrap();
    assert_eq!(
        verify_request(&app, Some(&sess1)).await.status(),
        StatusCode::OK
    );

    let login2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("{csrf_cookie}; {sess1}"))
                .body(Body::from(format!(
                    "username=alice&password=hunter2&csrf={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let sess2 = extract_cookie_pair(login2.headers(), "rs_auth_session").unwrap();
    assert_eq!(
        verify_request(&app, Some(&sess1)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        verify_request(&app, Some(&sess2)).await.status(),
        StatusCode::OK
    );
}
