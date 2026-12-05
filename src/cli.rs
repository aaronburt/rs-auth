use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use zeroize::Zeroizing;

use crate::{AppState, config, crypto, routes};

#[derive(Debug, Parser)]
#[command(
    name = "rs-auth",
    version,
    about = "Minimal Traefik forward-auth login portal"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    #[command(about = "Run the forward-auth HTTP server")]
    Serve {
        #[arg(
            short,
            long,
            default_value = "config.toml",
            help = "Path to configuration file"
        )]
        config: PathBuf,
    },
    #[command(about = "Probe the local /healthz endpoint (for container HEALTHCHECK)")]
    Healthcheck {
        #[arg(
            short,
            long,
            default_value = "config.toml",
            help = "Path to configuration file (used to discover [server].address)"
        )]
        config: PathBuf,
        #[arg(help = "Optional explicit socket address override (e.g. 127.0.0.1:9091)")]
        addr: Option<String>,
    },
    #[command(about = "Validate configuration file and print a summary")]
    CheckConfig {
        #[arg(
            short,
            long,
            default_value = "config.toml",
            help = "Path to configuration file"
        )]
        config: PathBuf,
        #[arg(long, help = "Treat configuration warnings as errors")]
        strict: bool,
    },
    #[command(about = "Hash a password with Argon2id (PHC format wrapped in single quotes)")]
    HashPassword {
        #[arg(
            long,
            help = "Read password as a single line from stdin instead of interactive TTY prompt"
        )]
        stdin: bool,
    },
    #[command(about = "Generate a new TOTP secret, otpauth:// URI, and terminal QR code")]
    TotpSecret {
        #[arg(help = "Account username for the authenticator label")]
        username: Option<String>,
        #[arg(
            long,
            default_value = "rs-auth",
            help = "Issuer label displayed in authenticator apps (must not contain ':')"
        )]
        issuer: String,
    },
    #[command(about = "Generate a 32-byte (64 hex chars) session secret for [session].secret")]
    GenerateSecret,
    #[command(about = "Generate a starter config.toml populated with a fresh session secret")]
    Init {
        #[arg(
            short,
            long,
            help = "Write output to file with 0600 permissions instead of stdout"
        )]
        output: Option<PathBuf>,
        #[arg(long, help = "Overwrite output file if it already exists")]
        force: bool,
    },
    #[command(about = "Interactively construct a [users.<name>] TOML snippet")]
    AddUser {
        #[arg(
            long,
            default_value = "rs-auth",
            help = "Issuer label for optional TOTP QR code (must not contain ':')"
        )]
        issuer: String,
    },
}

pub async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Serve { config: path } => run_serve(&path).await,
        Commands::Healthcheck { config: path, addr } => run_healthcheck(&path, addr.as_deref()),
        Commands::CheckConfig {
            config: path,
            strict,
        } => run_check_config(&path, strict),
        Commands::HashPassword { stdin } => run_hash_password(stdin),
        Commands::TotpSecret { username, issuer } => {
            run_totp_secret(username.as_deref().unwrap_or("user"), &issuer)
        }
        Commands::GenerateSecret => run_generate_secret(),
        Commands::Init { output, force } => run_init(output.as_deref(), force),
        Commands::AddUser { issuer } => run_add_user(&issuer),
    }
}

async fn run_serve(config_path: &Path) -> Result<(), String> {
    init_tracing();

    let loaded = config::load_from_file(config_path)?;
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }

    let addr = loaded.config.server.address;
    let portal_url = loaded.config.server.portal_url.clone();
    let user_count = loaded.config.users.len();
    let rule_count = loaded.config.access.rule_count();

    let state = std::sync::Arc::new(AppState::from_config(loaded.config)?);
    let app = routes::router(state);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;

    tracing::info!(
        %addr,
        %portal_url,
        users = user_count,
        access_rules = rule_count,
        "rs-auth listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("server error: {e}"))
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("rs_auth=info,tower_http=warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .compact()
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

pub fn resolve_healthcheck_addr(
    config_path: &Path,
    explicit_addr: Option<&str>,
) -> Result<SocketAddr, String> {
    if let Some(raw) = explicit_addr {
        return raw
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid healthcheck address '{raw}': {e}"));
    }

    let addr = config::load_address_only(config_path)
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9091));

    let normalized_ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    Ok(SocketAddr::new(normalized_ip, addr.port()))
}

pub fn run_healthcheck(config_path: &Path, explicit_addr: Option<&str>) -> Result<(), String> {
    let target = resolve_healthcheck_addr(config_path, explicit_addr)?;
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .map_err(|e| format!("healthcheck connect to {target} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("healthcheck write failed: {e}"))?;

    let mut buf = [0u8; 256];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("healthcheck read failed: {e}"))?;
    let reply = std::str::from_utf8(buf.get(..n).unwrap_or_default())
        .map_err(|_| "healthcheck received non-UTF-8 response".to_string())?;
    let first_line = reply.lines().next().unwrap_or("");
    if first_line.starts_with("HTTP/1.1 200") || first_line.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        Err(format!(
            "healthcheck failed: unexpected status '{first_line}'"
        ))
    }
}

fn run_check_config(config_path: &Path, strict: bool) -> Result<(), String> {
    let loaded = config::load_from_file(config_path)?;
    let totp_users = loaded
        .config
        .users
        .values()
        .filter(|u| u.totp.is_some())
        .count();

    println!(
        "Config OK: {} users ({} with TOTP), {} access rules, {} warnings",
        loaded.config.users.len(),
        totp_users,
        loaded.config.access.rule_count(),
        loaded.warnings.len(),
    );
    for w in &loaded.warnings {
        eprintln!("warning: {w}");
    }

    if strict && !loaded.warnings.is_empty() {
        return Err(format!(
            "check-config --strict failed with {} warning(s)",
            loaded.warnings.len()
        ));
    }
    Ok(())
}

fn run_hash_password(from_stdin: bool) -> Result<(), String> {
    let password = if from_stdin {
        read_password_stdin()?
    } else {
        prompt_confirmed_password()?
    };

    let hash = crypto::hash_password(password.as_bytes())?;
    println!("'{hash}'");
    Ok(())
}

fn read_password_stdin() -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read password from stdin: {e}"))?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("password from stdin cannot be empty".to_string());
    }
    Ok(line)
}

fn prompt_confirmed_password() -> Result<Zeroizing<String>, String> {
    let pwd1 = Zeroizing::new(rpassword::prompt_password("Password: ").map_err(|e| {
        format!("failed to read password from TTY ({e}); hint: pass 'docker run -it' or '--stdin'")
    })?);
    if pwd1.is_empty() {
        return Err("password cannot be empty".to_string());
    }
    let pwd2 = Zeroizing::new(rpassword::prompt_password("Confirm password: ").map_err(|e| {
        format!("failed to confirm password from TTY ({e}); hint: pass 'docker run -it' or '--stdin'")
    })?);
    if *pwd1 != *pwd2 {
        return Err("passwords do not match".to_string());
    }
    Ok(pwd1)
}

fn validate_issuer(issuer: &str) -> Result<(), String> {
    if issuer.trim().is_empty() || issuer.chars().count() > 64 {
        return Err("issuer must be non-empty and at most 64 characters".to_string());
    }
    if issuer.chars().any(char::is_control) {
        return Err("issuer must not contain control characters".to_string());
    }
    if issuer.contains(':') {
        return Err("issuer must not contain ':'".to_string());
    }
    Ok(())
}

fn run_totp_secret(username: &str, issuer: &str) -> Result<(), String> {
    validate_issuer(issuer)?;
    config::validate_username(username)?;

    let (base32, url) = crypto::generate_totp(username, issuer)?;
    let qr = render_unicode_qr(&url)?;

    println!("totp_secret = \"{}\"", *base32);
    println!("otpauth_uri = \"{url}\"");
    println!("\n{qr}");
    Ok(())
}

fn render_unicode_qr(url: &str) -> Result<String, String> {
    let code = QrCode::new(url.as_bytes()).map_err(|e| format!("QR generation failed: {e}"))?;
    Ok(code.render::<Dense1x2>().quiet_zone(true).build())
}

fn run_generate_secret() -> Result<(), String> {
    let secret = crypto::random_hex(32)?;
    println!("{secret}");
    Ok(())
}

pub fn render_starter_config(secret_hex: &str) -> String {
    format!(
        r#"# rs-auth configuration
# Host permissions for distroless Docker:
#   chown 65532:65532 config.toml && chmod 600 config.toml
# Validate before restarting:
#   rs-auth check-config --config config.toml

[server]
address = "0.0.0.0:9091"
# Public root URL of the portal. Must use https:// unless insecure_dev_mode = true,
# and its host must fall within session.domain.
portal_url = "https://auth.example.com"
# Portal heading and default TOTP issuer label (must not contain ':').
title = "rs-auth"
# Only these proxy IPs/CIDRs may call /api/verify or set X-Forwarded-* headers.
trusted_proxies = ["172.30.1.10/32"]
# Optional landing URL when visiting the portal directly without ?rd=.
# default_redirect_url = "https://home.example.com"
# Development only: allows http:// URLs and omits the Secure cookie flag.
# insecure_dev_mode = false

[session]
# Shared cookie domain covering the portal and all protected subdomains.
domain = "example.com"
cookie_name = "rs_auth_session"
# Persistent session TTL (s, m, h, d). Default: 12h.
expiry = "12h"
# Bump to invalidate all active sessions on next restart.
version = 1
# 64+ even-length hex secret generated by `rs-auth generate-secret`.
secret = "{secret_hex}"

[login]
# Failed password or TOTP attempts per username within the sliding window.
max_attempts = 5
window = "5m"

# Deny-by-default per-host access rules (exact host beats single-level *.domain).
[access."whoami.example.com"]
groups = ["admins", "family"]

[access."*.admin.example.com"]
groups = ["admins"]

# Users: add entries via `rs-auth add-user`
"#
    )
}

fn run_init(output: Option<&Path>, force: bool) -> Result<(), String> {
    let secret = crypto::random_hex(32)?;
    let content = render_starter_config(&secret);

    let Some(path) = output else {
        print!("{content}");
        return Ok(());
    };

    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create '{}': {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            format!(
                "failed to set 0600 permissions on '{}': {e}",
                path.display()
            )
        })?;
    }

    file.write_all(content.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    eprintln!("Wrote {}", path.display());
    Ok(())
}

fn run_add_user(issuer: &str) -> Result<(), String> {
    validate_issuer(issuer)?;

    let stdin = io::stdin();
    let mut reader = stdin.lock();

    let username = prompt_line(&mut reader, "Username: ")?;
    config::validate_username(&username)?;

    let display_name = prompt_line(&mut reader, "Display name (optional): ")?;
    let display_opt = if display_name.is_empty() {
        None
    } else {
        if display_name.chars().any(char::is_control) || display_name.chars().count() > 128 {
            return Err("invalid display_name".to_string());
        }
        Some(display_name)
    };

    let email = prompt_line(&mut reader, "Email (optional): ")?;
    let email_opt = if email.is_empty() {
        None
    } else {
        if email.chars().any(|c| c.is_whitespace() || c.is_control())
            || email.chars().count() > 254
            || !email.contains('@')
        {
            return Err("invalid email".to_string());
        }
        Some(email)
    };

    let groups_raw = prompt_line(&mut reader, "Groups (comma-separated, e.g. admins,users): ")?;
    let groups: Vec<String> = groups_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for g in &groups {
        if g.chars().any(char::is_control) || g.chars().count() > 128 {
            return Err(format!("invalid group name '{g}'"));
        }
    }

    let password = prompt_confirmed_password()?;
    let password_hash = crypto::hash_password(password.as_bytes())?;

    let totp_ans = prompt_line(&mut reader, "Enable TOTP? [Y/n]: ")?;
    let enable_totp = totp_ans.is_empty()
        || totp_ans.eq_ignore_ascii_case("y")
        || totp_ans.eq_ignore_ascii_case("yes");

    let totp_secret = if enable_totp {
        let (b32, url) = crypto::generate_totp(&username, issuer)?;
        let qr = render_unicode_qr(&url)?;
        eprintln!("\nScan this QR code with your authenticator app:");
        eprintln!("{qr}");
        eprintln!("otpauth URI: {url}\n");
        Some(b32)
    } else {
        None
    };

    let snippet = format_user_toml(
        &username,
        display_opt.as_deref(),
        email_opt.as_deref(),
        &groups,
        &password_hash,
        totp_secret.as_deref().map(String::as_str),
    );
    print!("{snippet}");
    Ok(())
}

fn prompt_line<R: BufRead>(reader: &mut R, prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed to read input: {e}"))?;
    if n == 0 {
        return Err("unexpected EOF while reading input".to_string());
    }
    Ok(line.trim().to_string())
}

pub fn format_user_toml(
    username: &str,
    display_name: Option<&str>,
    email: Option<&str>,
    groups: &[String],
    password_hash: &str,
    totp_secret: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("[users.");
    out.push_str(&format_toml_key(username));
    out.push_str("]\n");

    if let Some(dn) = display_name {
        out.push_str("display_name = ");
        out.push_str(&format_toml_string(dn));
        out.push('\n');
    }
    if let Some(em) = email {
        out.push_str("email = ");
        out.push_str(&format_toml_string(em));
        out.push('\n');
    }

    out.push_str("groups = [");
    for (idx, g) in groups.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&format_toml_string(g));
    }
    out.push_str("]\n");

    if !password_hash.contains('\'') && !password_hash.chars().any(char::is_control) {
        out.push_str("password = '");
        out.push_str(password_hash);
        out.push_str("'\n");
    } else {
        out.push_str("password = ");
        out.push_str(&format_toml_string(password_hash));
        out.push('\n');
    }

    if let Some(sec) = totp_secret {
        out.push_str("totp_secret = ");
        out.push_str(&format_toml_string(sec));
        out.push('\n');
    }

    out
}

fn format_toml_key(key: &str) -> String {
    let is_bare = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if is_bare {
        key.to_string()
    } else {
        format_toml_string(key)
    }
}

fn format_toml_string(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
