use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{ACCEPT, CONTENT_SECURITY_POLICY, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rs_auth::config::load_from_str;
use rs_auth::crypto::{Argon2Params, MIN_M_COST, hash_password_with_params};
use rs_auth::{AppState, build_router};
use tower::ServiceExt;

const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn setup_router() -> (Router, Arc<AppState>) {
    let pw = hash_password_with_params(
        b"pw",
        Argon2Params {
            m_cost: MIN_M_COST,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let cfg = format!(
        r#"
[server]
address = "127.0.0.1:9091"
portal_url = "https://auth.example.com"
trusted_proxies = ["172.30.1.10/32", "fd00::/64"]

[session]
domain = "example.com"
secret = "{TEST_SECRET}"

[access."whoami.example.com"]
groups = ["family", "admins"]

[access."special.admin.example.com"]
groups = ["ops"]

[access."*.admin.example.com"]
groups = ["admins"]

[users.alice]
display_name = "Alice Example"
email = "alice@example.com"
groups = ["family"]
password = '{pw}'

[users.bob]
groups = ["admins"]
password = '{pw}'
"#
    );
    let loaded = load_from_str(&cfg).unwrap();
    let state = Arc::new(AppState::from_config(loaded.config).unwrap());
    let router = build_router(Arc::clone(&state));
    (router, state)
}

fn cookie_for(state: &AppState, username: &str) -> String {
    let user = state.config.users.get(username).unwrap();
    let (hv, _, _) = state
        .session
        .create_session_cookie(&user.username, &user.fingerprint)
        .unwrap();
    hv.to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string()
}

fn make_verify_req(
    peer: &str,
    method: Option<&str>,
    uri: Option<&str>,
    host: Option<&str>,
    proto: Option<&str>,
    cookies: &[&str],
    extra_headers: &[(&str, &str)],
) -> Request<Body> {
    let mut b = Request::builder().uri("/api/verify");
    if let Some(m) = method {
        b = b.header("x-forwarded-method", m);
    }
    if let Some(u) = uri {
        b = b.header("x-forwarded-uri", u);
    }
    if let Some(h) = host {
        b = b.header("x-forwarded-host", h);
    }
    if let Some(p) = proto {
        b = b.header("x-forwarded-proto", p);
    }
    for c in cookies {
        b = b.header(COOKIE, *c);
    }
    for (k, v) in extra_headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    req
}

async fn body_text(res: axum::response::Response) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn trusted_proxies_enforce_ipv4_ipv6_and_ipv4_mapped() {
    let (router, state) = setup_router();
    let alice = cookie_for(&state, "alice");

    let untrusted = make_verify_req(
        "10.0.0.9:1234",
        Some("GET"),
        Some("/"),
        Some("whoami.example.com"),
        Some("https"),
        &[&alice],
        &[],
    );
    assert_eq!(
        router.clone().oneshot(untrusted).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let mapped_v6 = make_verify_req(
        "[::ffff:172.30.1.10]:1234",
        Some("GET"),
        Some("/"),
        Some("whoami.example.com"),
        Some("https"),
        &[&alice],
        &[],
    );
    assert_eq!(
        router.clone().oneshot(mapped_v6).await.unwrap().status(),
        StatusCode::OK
    );

    let v6_trusted = make_verify_req(
        "[fd00::42]:1234",
        Some("GET"),
        Some("/"),
        Some("whoami.example.com"),
        Some("https"),
        &[&alice],
        &[],
    );
    assert_eq!(
        router.oneshot(v6_trusted).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn access_matching_portal_host_denial_and_forbidden_html() {
    let (router, state) = setup_router();
    let alice = cookie_for(&state, "alice");
    let bob = cookie_for(&state, "bob");

    let denied_browser = make_verify_req(
        "172.30.1.10:1",
        Some("GET"),
        Some("/"),
        Some("grafana.admin.example.com"),
        Some("https"),
        &[&alice],
        &[(ACCEPT.as_str(), "text/html")],
    );
    let res = router.clone().oneshot(denied_browser).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let csp = res
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("style-src https://auth.example.com"));
    let html = body_text(res).await;
    assert!(html.contains("https://auth.example.com/style.css"));
    assert!(html.contains("https://auth.example.com/logout"));

    let bob_ok = make_verify_req(
        "172.30.1.10:1",
        Some("GET"),
        Some("/"),
        Some("grafana.admin.example.com:443"),
        Some("https"),
        &[&bob],
        &[],
    );
    assert_eq!(
        router.clone().oneshot(bob_ok).await.unwrap().status(),
        StatusCode::OK
    );

    let bob_exact_override = make_verify_req(
        "172.30.1.10:1",
        Some("GET"),
        Some("/"),
        Some("special.admin.example.com"),
        Some("https"),
        &[&bob],
        &[],
    );
    assert_eq!(
        router
            .clone()
            .oneshot(bob_exact_override)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    let bob_deep = make_verify_req(
        "172.30.1.10:1",
        Some("GET"),
        Some("/"),
        Some("a.b.admin.example.com"),
        Some("https"),
        &[&bob],
        &[],
    );
    assert_eq!(
        router.clone().oneshot(bob_deep).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let portal_req = make_verify_req(
        "172.30.1.10:1",
        Some("GET"),
        Some("/"),
        Some("auth.example.com"),
        Some("https"),
        &[&bob],
        &[],
    );
    assert_eq!(
        router.oneshot(portal_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn identity_headers_cookie_stripping_and_duplicate_cookies() {
    let (router, state) = setup_router();
    let alice = cookie_for(&state, "alice");
    let bob = cookie_for(&state, "bob");

    let res_alice = router
        .clone()
        .oneshot(make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/"),
            Some("whoami.example.com"),
            Some("https"),
            &[&format!("{alice}; __Host-rs_auth_csrf=deadbeef")],
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(res_alice.status(), StatusCode::OK);
    assert_eq!(res_alice.headers().get("remote-user").unwrap(), "alice");
    assert_eq!(res_alice.headers().get("remote-groups").unwrap(), "family");
    assert_eq!(
        res_alice.headers().get("remote-email").unwrap(),
        "alice@example.com"
    );
    assert_eq!(
        res_alice.headers().get("remote-name").unwrap(),
        "Alice Example"
    );
    assert!(res_alice.headers().get(COOKIE).is_none());
    assert!(res_alice.headers().get(SET_COOKIE).is_none());

    let res_bob = router
        .clone()
        .oneshot(make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/"),
            Some("whoami.example.com"),
            Some("https"),
            &[&format!("app_pref=1; {bob}; quirky=a b c")],
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(res_bob.status(), StatusCode::OK);
    assert_eq!(res_bob.headers().get("remote-user").unwrap(), "bob");
    assert!(res_bob.headers().get("remote-email").is_none());
    assert_eq!(res_bob.headers().get("remote-name").unwrap(), "bob");
    assert_eq!(
        res_bob.headers().get(COOKIE).unwrap(),
        "app_pref=1; quirky=a b c"
    );

    let dup = router
        .oneshot(make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/"),
            Some("whoami.example.com"),
            Some("https"),
            &[&alice, "rs_auth_session=tossed"],
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn required_forwarded_headers_and_browser_302_vs_api_401() {
    let (router, _) = setup_router();

    for req in [
        make_verify_req(
            "172.30.1.10:1",
            None,
            Some("/"),
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            None,
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/"),
            None,
            Some("https"),
            &[],
            &[],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/"),
            Some("whoami.example.com"),
            None,
            &[],
            &[],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/"),
            Some("a.example.com, b.example.com"),
            Some("https"),
            &[],
            &[],
        ),
    ] {
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

    let browser_res = router
        .clone()
        .oneshot(make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/items?ids=1,2"),
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[(ACCEPT.as_str(), "text/html,application/xhtml+xml")],
        ))
        .await
        .unwrap();
    assert_eq!(browser_res.status(), StatusCode::FOUND);
    assert_eq!(
        browser_res
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "https://auth.example.com/login?rd=https%3A%2F%2Fwhoami.example.com%2Fitems%3Fids%3D1%2C2"
    );

    for req in [
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/api"),
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[(ACCEPT.as_str(), "application/json")],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/api"),
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[(ACCEPT.as_str(), "*/*")],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("GET"),
            Some("/api"),
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[("sec-fetch-mode", "cors"), (ACCEPT.as_str(), "text/html")],
        ),
        make_verify_req(
            "172.30.1.10:1",
            Some("POST"),
            Some("/submit"),
            Some("whoami.example.com"),
            Some("https"),
            &[],
            &[(ACCEPT.as_str(), "text/html")],
        ),
    ] {
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
