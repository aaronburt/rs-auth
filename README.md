# rs-auth

A small, auditable, **Traefik-only** forward-auth login portal written in Rust and packaged in a static, non-root **distroless** container (`gcr.io/distroless/static-debian13:nonroot`, UID `65532`).

[![CI](https://github.com/aaronburt/rs-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/aaronburt/rs-auth/actions/workflows/ci.yml)
[![Release](https://github.com/aaronburt/rs-auth/actions/workflows/release.yml/badge.svg)](https://github.com/aaronburt/rs-auth/actions/workflows/release.yml)
[![Container Image](https://img.shields.io/badge/ghcr.io-aaronburt%2Frs--auth-blue?logo=docker)](https://github.com/aaronburt/rs-auth/pkgs/container/rs-auth)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

`rs-auth` is built for homelabs and small production deployments that want a low-maintenance, zero-persistence authentication gate in front of Traefik:

- **Zero disk / read-only runtime**: No database, no Redis, and no writable volumes. Runs cleanly with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- **Single central `config.toml`**: All server settings, session secrets, host access rules, and user accounts live in one file. No environment-variable overrides for secrets; edit and restart to apply changes.
- **Argon2id + optional RFC 6238 TOTP**: Password verification with optional two-step 6-digit TOTP and single-use MFA challenges.
- **Zero-JavaScript portal UI**: Server-rendered Askama HTML templates, adaptive light/dark CSS, and `script-src 'none'`.
- **Auditable security posture**: `#![forbid(unsafe_code)]`, `cookie >= 0.18.3` AES-256-GCM `PrivateJar`, strict Clippy denials, and `cargo-deny` supply-chain checks.

---

## Screenshots

Native light and dark styling via `prefers-color-scheme`, zero client-side JavaScript:

<table>
  <tr>
    <th>Sign In</th>
    <th>Two-Step TOTP</th>
    <th>Access Denied</th>
  </tr>
  <tr>
    <td>
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/login-dark.png">
        <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/login-light.png">
        <img alt="rs-auth sign-in page" src="docs/screenshots/login-light.png">
      </picture>
    </td>
    <td>
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mfa-dark.png">
        <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/mfa-light.png">
        <img alt="rs-auth two-step TOTP page" src="docs/screenshots/mfa-light.png">
      </picture>
    </td>
    <td>
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/forbidden-dark.png">
        <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/forbidden-light.png">
        <img alt="rs-auth access denied page" src="docs/screenshots/forbidden-light.png">
      </picture>
    </td>
  </tr>
</table>

---

## Non-Goals

`rs-auth` stays small and easy to audit by intentionally omitting features better served by heavier identity providers:

- **No database or persistent session store**: No SQLite/Postgres/Redis; in-memory revocation covers active TTLs until restart.
- **No OIDC, OAuth2, SAML, or LDAP**: Built strictly for Traefik `forwardAuth` header injection (`Remote-*`).
- **No WebAuthn/passkeys or recovery codes**: Supports Argon2id passwords plus optional standard 6-digit TOTP.
- **No per-host step-up MFA or "Remember this device"**: MFA applies to accounts with `totp_secret`, and all sessions share one fixed TTL (`12h` default).
- **No hot-reload or secret environment variables**: Configuration is validated once at startup from `config.toml`.
- **Traefik-only**: Request normalization and `Cookie` stripping target Traefik v3 `forwardAuth`.

---

## How It Works

```mermaid
sequenceDiagram
    participant C as Client
    participant T as Traefik (ForwardAuth)
    participant A as rs-auth
    participant B as Backend Service

    C->>T: GET https://whoami.example.com/secret
    T->>A: /api/verify (+ X-Forwarded-*, Cookie)
    alt Peer IP not in trusted_proxies
        A-->>T: 403 Forbidden
    else Valid session & host rule matches user groups
        A-->>T: 200 OK (+ Remote-*, auth cookies stripped)
        T->>B: Forward request with Remote-* headers
        B-->>C: App response
    else Valid session & host denied (or host == portal_host)
        A-->>T: 403 Forbidden (HTML for browser / plain text for API)
        T-->>C: 403 Forbidden
    else Missing, expired, or revoked session
        alt Browser navigation
            A-->>T: 302 -> https://auth.example.com/login?rd=...
            T-->>C: Redirect to portal
            C->>A: GET /login -> POST /login (+ optional POST /mfa)
            A-->>C: 303 -> rd (+ encrypted session cookie)
        else API / XHR / non-HTML request
            A-->>T: 401 Unauthorized
            T-->>C: 401 Unauthorized
        end
    end
```

---

## Quick Start (Distroless Docker + Traefik)

Multi-arch distroless images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry:

- Release tags: `ghcr.io/aaronburt/rs-auth:latest` (or pinned `:vX.Y.Z`)
- Latest `main` branch build: `ghcr.io/aaronburt/rs-auth:main`
- Standalone static musl binaries + `SHA256SUMS.txt`: [GitHub Releases](https://github.com/aaronburt/rs-auth/releases)

### 1. Create and validate `config.toml`

```bash
docker pull ghcr.io/aaronburt/rs-auth:latest

# Or build locally:
# docker build -t ghcr.io/aaronburt/rs-auth:latest .

# Generate starter config.toml with a random session secret
docker run --rm ghcr.io/aaronburt/rs-auth:latest init > config.toml

# Append one or more users interactively (password + optional TOTP QR code)
docker run --rm -i ghcr.io/aaronburt/rs-auth:latest add-user --issuer "rs-auth" >> config.toml

# Restrict host permissions for distroless UID 65532
chown 65532:65532 config.toml
chmod 600 config.toml

# Validate configuration cleanly (--strict treats warnings as errors)
docker run --rm -v "$PWD/config.toml:/config/config.toml:ro" \
  ghcr.io/aaronburt/rs-auth:latest check-config --config /config/config.toml --strict
```

### 2. Wire `rs-auth` into Traefik

Complete starter manifests live in [`examples/traefik/`](examples/traefik/). Put Traefik and `rs-auth` on a dedicated bridge network with a pinned proxy IP (`172.30.1.10`) matching `[server].trusted_proxies`:

`traefik.yml` (static config):

```yaml
entryPoints:
  web:
    address: ":80"
    http:
      redirections:
        entryPoint:
          to: websecure
          scheme: https
  websecure:
    address: ":443"
    http:
      # Mitigate header-alias smuggling (CVE-2026-54763 / GHSA-rf44-j88r-hh8c)
      aliasHeadersStrategy: delete

providers:
  file:
    filename: /etc/traefik/dynamic.yml
    watch: false
```

`dynamic.yml` (file provider):

```yaml
http:
  middlewares:
    rs-auth:
      forwardAuth:
        address: "http://rs-auth:9091/api/verify"
        trustForwardHeader: true
        authRequestHeaders:
          - Cookie
          - Accept
          - Sec-Fetch-Mode
          - X-Requested-With
          - Upgrade
        authResponseHeaders:
          - Remote-User
          - Remote-Groups
          - Remote-Email
          - Remote-Name
          - Cookie

  routers:
    portal:
      # Never route /api/verify or /healthz over the public internet
      rule: "Host(`auth.example.com`) && !PathPrefix(`/api/verify`) && !PathPrefix(`/healthz`)"
      entryPoints:
        - websecure
      tls: {}
      service: rs-auth

    whoami:
      rule: "Host(`whoami.example.com`)"
      entryPoints:
        - websecure
      tls: {}
      middlewares:
        - rs-auth
      service: whoami
```

Hardened `rs-auth` service in `docker-compose.yml` (full stack in [`examples/traefik/docker-compose.yml`](examples/traefik/docker-compose.yml)):

```yaml
services:
  rs-auth:
    image: ghcr.io/aaronburt/rs-auth:latest
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./config.toml:/config/config.toml:ro
    networks:
      - auth_net
```

### Critical Production Checklist

1. **Pin `/api/verify` callers**: Isolate Traefik + `rs-auth` on a dedicated Docker network and set `trusted_proxies = ["172.30.1.10/32"]` to Traefik's exact IP rather than a shared bridge subnet.
2. **Keep internal endpoints private**: Always exclude `/api/verify` and `/healthz` from your public portal router rule.
3. **Strip header aliases in Traefik**: Set `entryPoints.websecure.http.aliasHeadersStrategy: delete` in Traefik's static config.
4. **Strip auth cookies cleanly**: Include `Cookie` in `authResponseHeaders` so `rs-auth` removes `rs_auth_session` (and `__Host-*` auth cookies) while preserving unrelated downstream application cookies.
5. **Match UID `65532` permissions**: Host files with `0600` owned by `root` or UID `1000` fail with `Permission denied` inside `static-debian13:nonroot`; run `chown 65532:65532 config.toml && chmod 600 config.toml`.

---

## Identity Headers & Access Control

On an authorized `GET /api/verify`, `rs-auth` returns `200 OK` with these upstream headers:

| Header | Value / Behavior |
| --- | --- |
| `Remote-User` | Configured username (`[users.<name>]`). |
| `Remote-Groups` | Comma-separated group list (`""` when empty). |
| `Remote-Email` | User email when configured; omitted if unset. |
| `Remote-Name` | `display_name` when configured and non-empty; otherwise falls back to username. |
| `Cookie` | Auth cookies (`session`, `__Host-rs_auth_mfa`, `__Host-rs_auth_csrf`) stripped; remaining cookies preserved, or header omitted when none remain. |

Access control rules are **deny-by-default**:

- **Host matching**: Exact `[access."app.example.com"]` takes precedence over single-level wildcard `[access."*.admin.example.com"]` (two-level subdomains do not match a single-level wildcard). All rules must lie within `[session].domain`, and exact rules matching `portal_url`'s host are rejected at startup (`X-Forwarded-Host == portal_host` always returns `403`).
- **Browser vs API unauthenticated response**: Interactive `GET`/`HEAD` requests (`Sec-Fetch-Mode: navigate`, or HTML `Accept` without XHR/WebSocket markers) receive `302 Found` to `{portal_url}/login?rd=...` (strictly validated against `session.domain` and `portal_url` loops); non-HTML/API requests receive `401 Unauthorized`.

---

## Security Architecture

| Layer | Design / Enforcement |
| --- | --- |
| **Password hashing** | Argon2id `v=19` validated within strict bounds (`m=19456..=1048576` KiB, `t=1..=20`, `p=1..=16`, salt `>= 8` bytes, hash `>= 16` bytes), max 4 concurrent verifications (`503` after 3s wait), and aligned dummy hashing for unknown usernames. |
| **Two-factor auth** | RFC 6238 SHA1 6-digit TOTP (`totp-rs`, 30s step, skew ±1), canonical Base32 validation (`>= 16` bytes), per-user `TotpReplayCache`, and single-use `MfaChallenge` cookies (`ver` + `jti` revoked on use or lockout). |
| **Encrypted cookies** | `cookie >= 0.18.3` `PrivateJar` (AES-256-GCM with OS-RNG nonces and cookie-name AAD binding). MFA (`Max-Age=5m`) and CSRF cookies use `__Host-` + `Secure` (outside `insecure_dev_mode`), and duplicate session cookies are rejected (`400` on `/api/verify`). |
| **CSRF & HTTP hardening** | Double-submit `subtle` constant-time CSRF (`SameSite=Strict`), `script-src 'none'`, dynamic `form-action`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `8192`-byte body limit, `15s` request timeout, and strict single-value `X-Forwarded-*` checks. |
| **Brute-force protection** | Username-only split-map `LockoutTracker` spanning both password and TOTP failures: configured users sit in a non-evictable map isolated from the bounded (`10,000`-entry) unknown-username map; zero `X-Forwarded-For` trust. |
| **Code & container** | `#![forbid(unsafe_code)]`, denied `unwrap`/`panic`/`string_slice` and lossy integer casts, `cargo-deny` policy checks (`advisories`, `bans`, `licenses`, `sources`), `Zeroizing` secrets, static musl binary on `distroless/static-debian13:nonroot` (UID `65532`). |

---

## Revocation Semantics

- **Immediate in-memory revocation**: Signing out via `POST /logout`, completing or locking out an MFA challenge, or signing in again with an active session immediately records the token `jti` in the bounded (`100,000`-entry) in-memory `RevocationCache` until its TTL expires.
- **Durable revocation across container restarts**: Because nothing is written to disk, durable revocation across restarts is performed by editing `config.toml` and restarting:
  - Revoke all active sessions and MFA challenges globally: increment `[session].version`.
  - Revoke one user's sessions: increment `[users.<name>].session_version`, or rotate their `password` / `totp_secret` (which invalidates their credential fingerprint `fp`).

---

## CLI Reference

All setup, key generation, validation, and container healthcheck workflows live in the single binary:

| Command | Purpose |
| --- | --- |
| `rs-auth serve --config <path>` | Start the HTTP server (default: `config.toml`). |
| `rs-auth healthcheck [--config <path>] [<addr>]` | Probe `/healthz` against `[server].address` or explicit `<addr>` (used by Docker `HEALTHCHECK`). |
| `rs-auth check-config --config <path> [--strict]` | Validate `config.toml` and emit summary/warnings (`--strict` fails on any warning). |
| `rs-auth generate-secret` | Print a fresh 32-byte (64-hex-char) key for `[session].secret`. |
| `rs-auth hash-password [--stdin]` | Prompt for a confirmed password (or read one line from `--stdin`) and print a single-quoted Argon2id PHC string. |
| `rs-auth totp-secret [username] [--issuer <label>]` | Generate a 160-bit TOTP Base32 secret, `otpauth://` URI, and terminal Unicode QR code. |
| `rs-auth init [--output <path>] [--force]` | Emit a commented starter `config.toml` with a fresh `[session].secret` (`0600` when writing `--output`). |
| `rs-auth add-user [--issuer <label>]` | Prompt for user metadata, password, and optional TOTP enrollment and output a `[users.<name>]` snippet. |

---

## Configuration Schema

See [`config.example.toml`](config.example.toml) for a fully annotated template. Unknown TOML keys are rejected (`#[serde(deny_unknown_fields)]`).

<details>
<summary>Full <code>config.toml</code> schema reference</summary>

- **`[server]`**
  - `address` (required): Bind `ip:port` (e.g. `"0.0.0.0:9091"`).
  - `portal_url` (required): Public portal root URL (must be `https://` unless `insecure_dev_mode = true`, host must fall within `session.domain`).
  - `title` (optional, default `"rs-auth"`): UI title and default TOTP issuer (`1..=64` chars, no `:`).
  - `trusted_proxies` (required, non-empty): CIDR/IP list permitted to call `/api/verify`.
  - `default_redirect_url` (optional): Landing target when visiting `/` or `/login` without `?rd=`.
  - `insecure_dev_mode` (optional, default `false`): Local development only; allows `http://` URLs and disables `Secure` cookies and `__Host-` prefixes.
- **`[session]`**
  - `domain` (required): Parent cookie domain (e.g. `"example.com"`).
  - `cookie_name` (optional, default `"rs_auth_session"`): Session cookie name.
  - `expiry` (optional, default `"12h"`): Fixed session TTL using `s`, `m`, `h`, or `d` (`60s`..`30d`).
  - `version` (optional, default `1`): Global epoch; bump and restart to revoke all sessions.
  - `secret` (required): Even-length hex string of at least 64 characters (32+ bytes) from `rs-auth generate-secret`.
- **`[login]`**
  - `max_attempts` (optional, default `5`): Consecutive password + TOTP failures allowed per username in `window` (`1..=100`).
  - `window` (optional, default `"5m"`): Sliding lockout window (`10s`..`24h`).
- **`[access."<host>"]`**
  - Hostname (e.g. `"whoami.example.com"`) or single-level wildcard (`"*.admin.example.com"`) within `session.domain`. Exact matches override wildcards; rules matching `portal_url`'s host are rejected.
  - `groups` (required, non-empty): Users holding at least one listed group are granted access.
- **`[users.<name>]`**
  - `display_name` (optional), `email` (optional), `groups` (optional list).
  - `session_version` (optional, default `1`): Per-user epoch; bump and restart to revoke only that user's sessions.
  - `password` (required): Argon2id `v=19` PHC hash wrapped in single quotes (`m=19456..=1048576` KiB, `t=1..=20`, `p=1..=16`, salt `>= 8` bytes, output `>= 16` bytes).
  - `totp_secret` (optional): Canonical RFC 4648 Base32 secret (`>= 16` decoded bytes).

</details>

---

## Troubleshooting

| Symptom | Cause & Resolution |
| --- | --- |
| Container exits with `Permission denied` reading `/config/config.toml` | Host file is `0600` owned by a non-`65532` UID; run `chown 65532:65532 config.toml && chmod 600 config.toml`. |
| `/api/verify` returns `403` for valid sessions on an allowed host | Peer IP does not match `[server].trusted_proxies` (pin Traefik's container IP on the dedicated network, e.g. `172.30.1.10/32`), or `X-Forwarded-Host` equals `portal_url`'s host. |
| Redirect `?rd=` is dropped after login | `?rd=` targets an external host outside `session.domain`, uses `http://` without `insecure_dev_mode = true`, or points back to `portal_url`. |
| User locked out with `429 Too Many Requests` | Wait for `[login].window` (`5m` default) to elapse, or restart the container to clear in-memory lockout counters. |
| `check-config --strict` fails with permission or dev warnings | Verify `config.toml` is `0600` (`65532:65532`), `insecure_dev_mode` is unset/`false`, all users have groups, and every `[access]` group has a member. |

---

## Development & Verification

<details>
<summary>Local build, unit/integration tests, <code>cargo-deny</code>, image smoke checks, and live Traefik E2E</summary>

```bash
# Format check, strict Clippy, and all unit + integration tests
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

# Supply-chain policy check
cargo deny check advisories bans licenses sources

# Distroless multi-arch image smoke check
docker build -t rs-auth:test .
test "$(docker inspect rs-auth:test --format '{{.Config.User}}')" = "65532"
docker run --rm rs-auth:test --version

# Live end-to-end verification behind Traefik v3
docker compose -f e2e/docker-compose.yml up --build --abort-on-container-exit --exit-code-from tester
docker compose -f e2e/docker-compose.yml down -v
```

</details>

---

## License

Licensed under the [MIT License](LICENSE).
