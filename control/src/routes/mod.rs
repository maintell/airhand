//! 路由组装与公共辅助。

pub mod admin;
pub mod agent;
pub mod audit;
pub mod auth;
pub mod client;
pub mod console_proxy;
pub mod devices;
pub mod enrollments;
pub mod internal;
pub mod policies;
pub mod sessions;
pub mod system;
pub mod tokens;
pub mod users;
pub mod web;

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use serde::de::DeserializeOwned;

use crate::AppState;
use crate::error::ApiError;

pub fn public_router(state: Arc<AppState>) -> axum::Router {
    let api = axum::Router::new()
        .merge(console_proxy::router())
        .merge(admin::router())
        .merge(auth::router())
        .merge(system::router())
        .merge(users::router())
        .merge(policies::router())
        .merge(enrollments::router())
        .merge(devices::router())
        .merge(client::router())
        .merge(tokens::router())
        .merge(sessions::router())
        .merge(audit::router())
        .merge(agent::router())
        .merge(web::router());
    axum::Router::new()
        .merge(api)
        .with_state(state)
}

pub fn internal_router(state: Arc<AppState>) -> axum::Router {
    internal::router().with_state(state)
}

pub fn parse_json<T: DeserializeOwned>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    payload
        .map(|j| j.0)
        .map_err(|e| ApiError::validation(e.body_text()))
}

pub fn request_ip(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn request_ua(headers: &HeaderMap) -> Option<String> {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(200).collect())
}

pub fn no_content() -> impl IntoResponse {
    axum::http::StatusCode::NO_CONTENT
}
