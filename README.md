# rs-auth

A small, auditable, **Traefik-only** forward-auth login portal written in Rust and packaged in a static, non-root **distroless** container (`gcr.io/distroless/static-debian13:nonroot`, UID `65532`).

`rs-auth` optimizes for low operational complexity and minimal security maintenance burden:

- **Zero disk / read-only runtime**: No database, no writable volumes, no persistent state files. Runs cleanly with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- **Single central `config.toml`**: Holds all server, session, access-control, and user definitions. No environment-variable secret overrides; edit `config.toml` and restart to apply changes.
- **Argon2id + optional RFC 6238 TOTP**: Password authentication with optional two-step 6-digit TOTP and single-use MFA challenge tokens.
- **Zero-JavaScript portal UI**: Server-rendered, compile-time-escaped Askama HTML templates with external static CSS and strict CSP (`script-src 'none'`).
- **Authenticated encrypted cookies (`PrivateJar`)**: AES-256-GCM via `cookie >= 0.18.3` with cookie names authenticated as AAD (preventing cross-cookie replay) and `subtle` double-submit CSRF tokens.
- **Auditable Rust security posture**: `#![forbid(unsafe_code)]`, strict Clippy denials, no `unwrap`/`panic` in runtime paths, and supply-chain verification via `cargo-deny`.

---

## Quick Start (Distroless Docker + Traefik)

Multi-arch distroless images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry:

- Release tags: `ghcr.io/aaronburt/rs-auth:latest` (or pinned `:vX.Y.Z`)
- Latest `main` branch build: `ghcr.io/aaronburt/rs-auth:main`
- Standalone static musl binaries + `SHA256SUMS.txt`: [GitHub Releases](https://github.com/aaronburt/rs-auth/releases)

### 1. Pull (or build) the image

```bash
docker pull ghcr.io/aaronburt/rs-auth:latest

# Or build locally:
# docker build -t ghcr.io/aaronburt/rs-auth:latest .
```

### 2. Generate `config.toml` and add users

```bash
docker run --rm ghcr.io/aaronburt/rs-auth:latest init > config.toml

# Add one or more users interactively and append them to config.toml
docker run --rm -i ghcr.io/aaronburt/rs-auth:latest add-user --issuer "rs-auth" >> config.toml

# Lock down host file permissions for distroless UID 65532
chown 65532:65532 config.toml
chmod 600 config.toml

# Validate configuration cleanly (--strict treats warnings as errors)
docker run --rm -v "$PWD/config.toml:/config/config.toml:ro" \
  ghcr.io/aaronburt/rs-auth:latest check-config --config /config/config.toml --strict
```

### 3. Deploy with Traefik

See [`examples/traefik/`](examples/traefik/) for a ready-to-adapt Compose stack, static config, and dynamic routing rules.

Important production requirements:

1. **Restrict `/api/verify` callers**: Put Traefik and `rs-auth` on a dedicated Docker bridge network, assign Traefik a static IP (for example `172.30.1.10`), and pin `[server].trusted_proxies = ["172.30.1.10/32"]`.
2. **Never route `/api/verify` or `/healthz` publicly**: Include `!PathPrefix(\`/api/verify\`) && !PathPrefix(\`/healthz\`)` on your public portal router rule.
3. **Mitigate HTTP header-alias smuggling**: Enable `entryPoints.websecure.http.aliasHeadersStrategy: delete` in Traefik's static config (mitigates `CVE-2026-54763` / `GHSA-rf44-j88r-hh8c`).
4. **Prevent session cookie leakage to backends**: Configure `authResponseHeaders` to forward `Remote-User`, `Remote-Groups`, `Remote-Email`, `Remote-Name`, and `Cookie`. `rs-auth` strips internal auth cookies on `/api/verify` and omits the `Cookie` header when no application cookies remain so Traefik strips it cleanly.
5. **Host permissions for distroless UID `65532`**: Host files with `0600` ownership other than `65532:65532` cannot be read when bind-mounted `:ro` into `static-debian13:nonroot`; run `chown 65532:65532 config.toml && chmod 600 config.toml`.

---

## CLI Reference

All setup, secret generation, validation, and container healthcheck tasks are built into the single binary:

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

## Configuration Schema (`config.toml`)

See [`config.example.toml`](config.example.toml) for a full annotated template. All unknown keys are rejected (`#[serde(deny_unknown_fields)]`).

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

---

## Revocation Semantics

- **Immediate in-memory revocation**: Signing out via `POST /logout` (or completing/failing out a 2FA challenge, or signing in again with an active session) immediately records the cookie's `jti` in the bounded in-memory revocation cache until expiry.
- **Durable revocation across container restarts**: Because `rs-auth` writes nothing to disk, durable revocation across restarts is performed by updating `config.toml` and restarting:
  - Rotate all sessions globally: increment `[session].version`.
  - Rotate one user's sessions: increment `[users.<name>].session_version`, or rotate their `password` / `totp_secret` (which automatically invalidates their stored credential fingerprint `fp`).

---

## Development & Verification

```bash
# Format check, strict Clippy, and all unit + integration tests
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

# Supply-chain policy check
cargo deny check advisories bans licenses sources

# Distroless image smoke check
docker build -t rs-auth:test .
test "$(docker inspect rs-auth:test --format '{{.Config.User}}')" = "65532"
docker run --rm rs-auth:test --version

# Live end-to-end verification behind Traefik v3
docker compose -f e2e/docker-compose.yml up --build --abort-on-container-exit --exit-code-from tester
docker compose -f e2e/docker-compose.yml down -v
```

---

## License

Licensed under the [MIT License](LICENSE).

