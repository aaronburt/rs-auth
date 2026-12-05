pub mod access;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod net;
pub mod routes;
pub mod session;
pub mod state;
pub mod ui;

use std::sync::Arc;

use axum::Router;

use crate::config::Config;
use crate::crypto::PasswordVerifier;
use crate::session::SessionManager;
use crate::state::{LockoutTracker, RevocationCache, TotpReplayCache};
use crate::ui::SecurityHeaders;

#[derive(Debug)]
pub struct AppState {
    pub config: Config,
    pub verifier: PasswordVerifier,
    pub session: SessionManager,
    pub revocation: RevocationCache,
    pub lockout: LockoutTracker,
    pub totp_replay: TotpReplayCache,
    pub security_headers: SecurityHeaders,
}

impl AppState {
    pub fn from_config(config: Config) -> Result<Self, String> {
        let verifier = PasswordVerifier::new(config.dummy_argon2_params)?;
        let session = SessionManager::new(&config.session, config.server.insecure_dev_mode);
        let lockout = LockoutTracker::new(config.login.max_attempts, config.login.window);
        let security_headers = SecurityHeaders::from_config(&config)?;
        Ok(Self {
            config,
            verifier,
            session,
            revocation: RevocationCache::new(),
            lockout,
            totp_replay: TotpReplayCache::new(),
            security_headers,
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    routes::router(state)
}
