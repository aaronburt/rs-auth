use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, REFERRER_POLICY,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rs_auth::config::load_from_str;
use rs_auth::crypto::{Argon2Params, MIN_M_COST, generate_totp, hash_password_with_params};
use rs_auth::state::LockoutTracker;
use rs_auth::{AppState, build_router};
use tower::ServiceExt;

const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn build_hardening_app(insecure_dev: bool, totp_b32: Option<&str>) -> Router {
    let pw = hash_password_with_params(
        b"hunter2",
        Argon2Params {
            m_cost: MIN_M_COST,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let scheme = if insecure_dev { "http" } else { "https" };
    let totp_line = totp_b32
        .map(|s| format!("totp_secret = \"{s}\""))
        .unwrap_or_default();
    let cfg = format!(
        r#"
[server]
address = "127.0.0.1:9091"
portal_url = "{scheme}://auth.example.com"
trusted_proxies = ["127.0.0.1/32"]
insecure_dev_mode = {insecure_dev}

[session]
domain = "example.com"
secret = "{TEST_SECRET}"

[login]
max_attempts = 3
window = "5m"

[access."app.example.com"]
groups = ["users"]

[users.alice]
groups = ["users"]
password = '{pw}'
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

fn extract_csrf_value(html: &str) -> String {
    html.split_once("name=\"csrf\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
        .to_string()
}

#[tokio::test]
async fn csrf_enforced_on_login_mfa_and_logout() {
    let app = build_hardening_app(false, None);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(res.headers(), "__Host-rs_auth_csrf").unwrap();

    for path in ["/login", "/mfa", "/logout"] {
        let body = if path == "/login" {
            "username=alice&password=hunter2&csrf=0000000000000000000000000000000000000000000000000000000000000000"
        } else if path == "/mfa" {
            "code=123456&csrf=0000000000000000000000000000000000000000000000000000000000000000"
        } else {
            "csrf=0000000000000000000000000000000000000000000000000000000000000000"
        };
        let mismatched = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, &csrf_cookie)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatched.status(), StatusCode::FORBIDDEN);

        let no_cookie = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_cookie.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn open_redirects_and_portal_loops_are_dropped() {
    let app = build_hardening_app(false, None);

    for bad_rd in [
        "https://evil.com/",
        "https://badexample.com/",
        "//evil.com/",
        "http://app.example.com/",
        "https://auth.example.com/login",
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/login?rd={bad_rd}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csrf_cookie = extract_cookie_pair(res.headers(), "__Host-rs_auth_csrf").unwrap();
        let html = body_text(res).await;
        assert!(!html.contains("name=\"rd\""));
        let csrf_token = extract_csrf_value(&html);

        let post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(COOKIE, &csrf_cookie)
                    .body(Body::from(format!(
                        "username=alice&password=hunter2&csrf={csrf_token}&rd={bad_rd}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::SEE_OTHER);
        assert_eq!(post.headers().get(LOCATION).unwrap(), "/");
    }
}

#[tokio::test]
async fn failed_login_preserves_csrf_and_rd_and_locks_out_across_password_and_totp() {
    let (totp_b32, _) = generate_totp("alice", "rs-auth").unwrap();
    let app = build_hardening_app(false, Some(&totp_b32));

    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login?rd=https%3A%2F%2Fapp.example.com%2Fdash")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(page.headers(), "__Host-rs_auth_csrf").unwrap();
    let csrf_token = extract_csrf_value(&body_text(page).await);

    let bad_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=wrong&csrf={csrf_token}&rd=https%3A%2F%2Fapp.example.com%2Fdash"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_pw.status(), StatusCode::UNAUTHORIZED);
    let bad_html = body_text(bad_pw).await;
    assert_eq!(extract_csrf_value(&bad_html), csrf_token);
    assert!(bad_html.contains("value=\"https://app.example.com/dash\""));

    let bad_pw2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, &csrf_cookie)
                .body(Body::from(format!(
                    "username=alice&password=wrong&csrf={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_pw2.status(), StatusCode::UNAUTHORIZED);

    let ok_pw = app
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
    assert_eq!(ok_pw.status(), StatusCode::SEE_OTHER);
    let mfa_cookie = extract_cookie_pair(ok_pw.headers(), "__Host-rs_auth_mfa").unwrap();

    let totp = rs_auth::crypto::build_totp(&totp_b32, "alice", "rs-auth").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid_num: u32 = totp.generate(now).to_string().parse().unwrap();
    let wrong_code = format!("{:06}", (valid_num + 111_111) % 1_000_000);

    let bad_totp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mfa")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(COOKIE, format!("{csrf_cookie}; {mfa_cookie}"))
                .body(Body::from(format!("code={wrong_code}&csrf={csrf_token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_totp.status(), StatusCode::TOO_MANY_REQUESTS);

    let locked_login = app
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
    assert_eq!(locked_login.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[test]
fn lockout_split_maps_prevent_unknown_user_flood_eviction() {
    let tracker = LockoutTracker::with_max_unknown_users(2, Duration::from_secs(300), 5);
    let now = Instant::now();
    tracker.record_failure("alice", true, now);
    tracker.record_failure("alice", true, now + Duration::from_secs(1));
    assert!(tracker.is_locked("alice", true, now + Duration::from_secs(2)));

    for i in 0..100 {
        let u = format!("unknown-{i}");
        tracker.record_failure(&u, false, now + Duration::from_secs(3));
        tracker.record_failure(&u, false, now + Duration::from_secs(4));
    }
    assert!(tracker.is_locked("alice", true, now + Duration::from_secs(5)));
}

#[tokio::test]
async fn security_headers_csp_form_action_and_dup_login_cookie_recovery() {
    let prod = build_hardening_app(false, None);
    let res = prod
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .header(COOKIE, "rs_auth_session=dup1; rs_auth_session=dup2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csp = res
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'none'"));
    assert!(csp.contains("form-action 'self' https://example.com https://*.example.com"));
    assert_eq!(
        res.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(res.headers().get(REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(res.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(res.headers().get(CACHE_CONTROL).unwrap(), "no-store");

    let css = prod
        .oneshot(
            Request::builder()
                .uri("/style.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css.status(), StatusCode::OK);
    assert_eq!(
        css.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );

    let dev = build_hardening_app(true, None);
    let dev_res = dev
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let dev_csp = dev_res
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(dev_csp.contains("http://example.com:*"));
    assert!(dev_csp.contains("http://*.example.com:*"));
}
