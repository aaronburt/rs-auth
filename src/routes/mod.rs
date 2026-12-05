mod health;
mod login;
mod logout;
mod verify;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{any, get};
use tower_http::timeout::TimeoutLayer;

use crate::{AppState, ui};

const MAX_BODY_BYTES: usize = 8 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/verify", any(verify::handle))
        .route("/", get(login::index))
        .route("/login", get(login::show_login).post(login::submit_login))
        .route("/mfa", get(login::show_mfa).post(login::submit_mfa))
        .route(
            "/logout",
            get(logout::show_logout).post(logout::submit_logout),
        )
        .route("/style.css", get(ui::stylesheet))
        .route("/healthz", get(health::healthz))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            ui::security_headers_middleware,
        ))
        .with_state(state)
}
