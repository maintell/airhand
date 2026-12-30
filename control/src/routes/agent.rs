//! Agent L1 概览与 L2 管理助手接口。

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State, rejection::JsonRejection};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::agent;
use crate::auth::{AdminAuth, AgentAuth, record_admin_audit};
use crate::error::{ApiError, ApiResult};
use crate::workbench;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/agent/config", get(get_config).patch(patch_config))
        .route("/api/v1/agent/test", post(post_test))
        .route("/api/v1/agent/summary", get(get_summary))
        .route(
            "/api/v1/agent/conversations",
            get(list_conversations).post(create_conversation),
        )
        .route(
            "/api/v1/agent/conversations/{id}",
            get(get_conversation).patch(rename_conversation).delete(delete_conversation),
        )
        .route("/api/v1/agent/conversations/{id}/messages", post(post_message))
        .route("/api/v1/agent/actions/{id}/confirm", post(confirm_action))
        .route("/api/v1/agent/actions/{id}/cancel", post(cancel_action))
        .route("/api/v1/agent/workbench/tasks", get(list_workbench_tasks).post(create_workbench_task))
        .route("/api/v1/agent/workbench/tasks/{id}", get(get_workbench_task))
        .route("/api/v1/agent/workbench/tasks/{id}/cancel", post(cancel_workbench_task))
        .route("/api/v1/agent/workbench/tasks/{id}/pause", post(pause_workbench_task))
        .route("/api/v1/agent/workbench/tasks/{id}/confirm", post(confirm_workbench_task))
        .route("/api/v1/agent/workbench/tasks/{id}/artifacts/{name}", get(get_workbench_artifact))
}

fn require_agent_or_settings_read(user: &crate::auth::AuthUser) -> Result<(), ApiError> {
    if user.has_permission("agent.use") || user.has_permission("settings.read") {
        Ok(())
    } else {
        Err(ApiError::forbidden("missing permission agent.use"))
    }
}

async fn get_config(State(state): State<Arc<AppState>>, AgentAuth(user): AgentAuth) -> ApiResult<Json<Value>> {
    require_agent_or_settings_read(&user)?;
    let conn = state.db.lock();
    Ok(Json(agent::public_config(&conn, &user.tenant_id)))
}

async fn patch_config(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<Value>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("settings.write")?;
    user.require_step_up()?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let patch = json!({"agent": body});
    crate::routes::system::apply_settings_patch(&conn, &state.config.data_dir, &user, &patch)?;
    Ok(Json(agent::public_config(&conn, &user.tenant_id)))
}

async fn post_test(State(state): State<Arc<AppState>>, AdminAuth(user): AdminAuth) -> ApiResult<Json<Value>> {
    user.require("settings.write")?;
    let result = agent::test_connection(&state, &user).await?;
    let ok = result["ok"].as_bool().unwrap_or(false);
    {
        let conn = state.db.lock();
        let _ = record_admin_audit(
            &conn,
            &user,
            "admin.agent.config_tested",
            None,
            if ok { "success" } else { "failed" },
            json!({
                "ok": ok,
                "latencyMs": result["latencyMs"],
                "error": result.get("error").and_then(Value::as_str).map(|s| s.chars().take(160).collect::<String>())
            }),
        );
    }
    Ok(Json(result))
}

async fn get_summary(State(state): State<Arc<AppState>>, AgentAuth(user): AgentAuth) -> ApiResult<Json<Value>> {
    if !user.has_permission("agent.use") && !user.has_permission("audit.read") {
        return Err(ApiError::forbidden("missing permission agent.use"));
    }
    let conn = state.db.lock();
    Ok(Json(agent::summary(&conn, &user.tenant_id)?))
}

async fn list_conversations(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let conn = state.db.lock();
    Ok(Json(agent::list_conversations(&conn, &user)?))
}

#[derive(Deserialize, Default)]
struct CreateConversationBody {
    #[serde(default)]
    title: Option<String>,
}

async fn create_conversation(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    payload: Result<Json<CreateConversationBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("agent.use")?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    let conv = agent::create_conversation(&conn, &user, body.title.as_deref())?;
    Ok((StatusCode::CREATED, Json(conv)))
}

async fn get_conversation(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let conn = state.db.lock();
    Ok(Json(agent::get_conversation(&conn, &user, &id)?))
}

#[derive(Deserialize)]
struct RenameBody {
    title: String,
}

async fn rename_conversation(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
    payload: Result<Json<RenameBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    Ok(Json(agent::rename_conversation(&conn, &user, &id, &body.title)?))
}

async fn delete_conversation(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    user.require("agent.use")?;
    let conn = state.db.lock();
    agent::delete_conversation(&conn, &user, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MessageBody {
    content: String,
}

async fn post_message(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
    payload: Result<Json<MessageBody>, JsonRejection>,
) -> ApiResult<Response> {
    user.require("agent.use")?;
    let body = parse_json(payload)?;
    let (rt, tools) = agent::prepare_chat(state.clone(), user.clone(), id.clone(), body.content).await?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    tokio::spawn(async move {
        if let Err(e) = agent::run_chat_loop(state, user, id, rt, tools, tx.clone()).await {
            let _ = tx.send(json!({"type": "error", "message": e.message}));
            let _ = tx.send(json!({"type": "done"}));
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|v| (Ok::<_, std::convert::Infallible>(format!("data: {v}\n\n")), rx))
    });
    let mut res = Response::new(Body::from_stream(stream));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(res)
}

async fn confirm_action(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(agent::confirm_action(&state, &user, &id)?))
}

async fn cancel_action(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(agent::cancel_action(&state, &user, &id)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkbenchTaskBody {
    device_id: String,
    task: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    max_steps: Option<u32>,
    #[serde(default)]
    max_seconds: Option<i64>,
    #[serde(default)]
    token_budget: Option<i64>,
}

async fn create_workbench_task(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    headers: HeaderMap,
    payload: Result<Json<WorkbenchTaskBody>, JsonRejection>,
) -> ApiResult<Response> {
    let body = parse_json(payload)?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    if cookie.is_empty() {
        return Err(ApiError::validation("session cookie required"));
    }
    let rx = workbench::start(
        state,
        user,
        workbench::StartArgs {
            cookie,
            device_id: body.device_id,
            prompt: body.task,
            mode: body.mode,
            max_steps: body.max_steps,
            max_seconds: body.max_seconds,
            token_budget: body.token_budget,
        },
    )
    .await?;
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|v| (Ok::<_, std::convert::Infallible>(format!("data: {v}\n\n")), rx))
    });
    let mut res = Response::new(Body::from_stream(stream));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(res)
}

async fn list_workbench_tasks(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let conn = state.db.lock();
    Ok(Json(workbench::list_tasks(&conn, &user)?))
}

async fn get_workbench_task(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let conn = state.db.lock();
    Ok(Json(workbench::get_task(&conn, &user, &id)?))
}

async fn cancel_workbench_task(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    Ok(Json(workbench::cancel_task(&state, &user, &id)?))
}

#[derive(Deserialize)]
struct PauseBody {
    paused: bool,
}

async fn pause_workbench_task(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
    payload: Result<Json<PauseBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let body = parse_json(payload)?;
    Ok(Json(workbench::set_paused(&state, &user, &id, body.paused)?))
}

#[derive(Deserialize)]
struct ConfirmBody {
    decision: String,
}

async fn confirm_workbench_task(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path(id): Path<String>,
    payload: Result<Json<ConfirmBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("agent.use")?;
    let body = parse_json(payload)?;
    Ok(Json(workbench::confirm_task(&state, &user, &id, &body.decision)?))
}

async fn get_workbench_artifact(
    State(state): State<Arc<AppState>>,
    AgentAuth(user): AgentAuth,
    Path((id, name)): Path<(String, String)>,
) -> ApiResult<Response> {
    user.require("agent.use")?;
    let path = workbench::artifact_path(&state, &user, &id, &name)?;
    let bytes = std::fs::read(&path).map_err(|e| ApiError::internal(format!("read artifact failed: {e}")))?;
    let mut res = Response::new(Body::from(bytes));
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=300"));
    Ok(res)
}
