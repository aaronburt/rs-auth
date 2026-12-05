use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;

use rs_auth::cli::format_user_toml;
use rs_auth::config::load_from_str;
use rs_auth::crypto::{Argon2Params, MIN_M_COST, hash_password_with_params};
use rs_auth::{AppState, build_router};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_rs-auth");

#[test]
fn generate_secret_and_hash_password_and_totp_secret() {
    let sec_out = Command::new(BIN).arg("generate-secret").output().unwrap();
    assert!(sec_out.status.success());
    let sec = String::from_utf8(sec_out.stdout).unwrap();
    let sec = sec.trim();
    assert_eq!(sec.len(), 64);
    assert!(sec.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let mut child = Command::new(BIN)
        .args(["hash-password", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"my-secret-password\n")
        .unwrap();
    let hash_out = child.wait_with_output().unwrap();
    assert!(hash_out.status.success());
    let hash_str = String::from_utf8(hash_out.stdout).unwrap();
    let hash_str = hash_str.trim();
    assert!(hash_str.starts_with("'$argon2id$v=19$"));
    assert!(hash_str.ends_with('\''));

    let totp_out = Command::new(BIN)
        .args(["totp-secret", "alice", "--issuer", "MyPortal"])
        .output()
        .unwrap();
    assert!(totp_out.status.success());
    let totp_txt = String::from_utf8(totp_out.stdout).unwrap();
    assert!(totp_txt.contains("totp_secret = \""));
    assert!(totp_txt.contains("otpauth://totp/MyPortal:alice"));

    let bad_issuer = Command::new(BIN)
        .args(["totp-secret", "alice", "--issuer", "Bad:Issuer"])
        .output()
        .unwrap();
    assert!(!bad_issuer.status.success());
}

#[test]
fn init_and_check_config_strict_behavior() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");

    let init_out = Command::new(BIN)
        .arg("init")
        .arg("--output")
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(init_out.status.success());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let second_init = Command::new(BIN)
        .arg("init")
        .arg("--output")
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(!second_init.status.success());

    let forced = Command::new(BIN)
        .arg("init")
        .arg("--output")
        .arg(&cfg_path)
        .arg("--force")
        .output()
        .unwrap();
    assert!(forced.status.success());

    assert!(
        Command::new(BIN)
            .args(["check-config", "--config"])
            .arg(&cfg_path)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !Command::new(BIN)
            .args(["check-config", "--strict", "--config"])
            .arg(&cfg_path)
            .status()
            .unwrap()
            .success()
    );

    let pw = hash_password_with_params(
        b"pw",
        Argon2Params {
            m_cost: MIN_M_COST,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let full = format!(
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
password = '{pw}'
"#
    );
    fs::write(&cfg_path, full).unwrap();
    assert!(
        Command::new(BIN)
            .args(["check-config", "--strict", "--config"])
            .arg(&cfg_path)
            .status()
            .unwrap()
            .success()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            !Command::new(BIN)
                .args(["check-config", "--strict", "--config"])
                .arg(&cfg_path)
                .status()
                .unwrap()
                .success()
        );
    }
}

#[test]
fn add_user_toml_formatter_quotes_special_usernames() {
    let pw = hash_password_with_params(
        b"pw",
        Argon2Params {
            m_cost: MIN_M_COST,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .unwrap();
    let snippet_email = format_user_toml(
        "alice@example.com",
        Some("Alice \"A\""),
        Some("alice@example.com"),
        &["admins".to_string(), "users".to_string()],
        &pw,
        Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
    );
    assert!(snippet_email.starts_with("[users.\"alice@example.com\"]\n"));

    let snippet_dot = format_user_toml("first.last", None, None, &["users".to_string()], &pw, None);
    assert!(snippet_dot.starts_with("[users.\"first.last\"]\n"));

    let full_toml = format!(
        r#"
[server]
address = "127.0.0.1:9091"
portal_url = "https://auth.example.com"
trusted_proxies = ["127.0.0.1/32"]

[session]
domain = "example.com"
secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[access."app.example.com"]
groups = ["admins", "users"]

{snippet_email}
{snippet_dot}
"#
    );
    let loaded = load_from_str(&full_toml).unwrap();
    assert!(loaded.config.users.contains_key("alice@example.com"));
    assert!(loaded.config.users.contains_key("first.last"));
}

#[tokio::test]
async fn healthcheck_succeeds_against_live_server_and_fails_on_closed_port() {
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
address = "127.0.0.1:0"
portal_url = "https://auth.example.com"
trusted_proxies = ["127.0.0.1/32"]

[session]
domain = "example.com"
secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[users.alice]
groups = ["users"]
password = '{pw}'
"#
    );
    let loaded = load_from_str(&cfg).unwrap();
    let state = Arc::new(AppState::from_config(loaded.config).unwrap());
    let router = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let ok_status = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .args(["healthcheck", &addr.to_string()])
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(ok_status.success());

    handle.abort();
    let _ = handle.await;

    let fail_status = tokio::task::spawn_blocking(move || {
        Command::new(BIN)
            .args(["healthcheck", &addr.to_string()])
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!fail_status.success());
}
