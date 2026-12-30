//! 管理后台前端（`/admin/`）静态资源服务。
//!
//! 前端构建产物目录由 `AIRHAND_CONTROL_ADMIN_DIR` 指定（镜像内默认 `/usr/share/airhand/admin`），
//! 本地调试默认读取 `control/admin/dist`。只托管目录内的普通文件，SPA 路由回落到 `index.html`。

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::AppState;

const CSP: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
const CACHE_REVALIDATE: &str = "no-cache";

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/admin", get(index))
        .route("/admin/", get(index))
        .route("/admin/{*path}", get(asset))
}

async fn index(State(state): State<Arc<AppState>>) -> Response {
    serve_index(&state).await
}

async fn asset(State(state): State<Arc<AppState>>, UrlPath(path): UrlPath<String>) -> Response {
    let Some(dir) = state.config.admin_dir.as_deref() else {
        return not_installed();
    };
    let Some(rel) = sanitize(&path) else {
        return not_found();
    };
    if rel.as_os_str().is_empty() {
        return serve_index(&state).await;
    }
    let first_is_assets = matches!(rel.components().next(), Some(Component::Normal(s)) if s == "assets");
    match tokio::fs::read(dir.join(&rel)).await {
        Ok(bytes) => {
            let cache = if first_is_assets { CACHE_IMMUTABLE } else { CACHE_REVALIDATE };
            file_response(bytes, mime_for(&rel), cache, false)
        }
        // assets/ 下的文件或任何带扩展名的路径缺失都按 404 处理（不要拿 index.html 冒充 JS/CSS）
        Err(_) if first_is_assets || rel.extension().is_some() => not_found(),
        Err(_) => serve_index(&state).await,
    }
}

async fn serve_index(state: &AppState) -> Response {
    let Some(dir) = state.config.admin_dir.as_deref() else {
        return not_installed();
    };
    match tokio::fs::read(dir.join("index.html")).await {
        Ok(bytes) => file_response(bytes, "text/html; charset=utf-8", CACHE_REVALIDATE, true),
        Err(_) => not_installed(),
    }
}

/// 把 URL 路径拆成安全相对路径：拒绝 `..`、反斜杠与空字节，跳过空段和 `.`。
fn sanitize(path: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains('\\') || part.contains('\0') {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

fn mime_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") | Some("map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn file_response(bytes: Vec<u8>, content_type: &'static str, cache: &'static str, is_html: bool) -> Response {
    let mut res = (StatusCode::OK, bytes).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(HeaderName::from_static("referrer-policy"), HeaderValue::from_static("no-referrer"));
    if is_html {
        h.insert(HeaderName::from_static("content-security-policy"), HeaderValue::from_static(CSP));
    }
    res
}

fn not_found() -> Response {
    let mut res = (StatusCode::NOT_FOUND, "not found").into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

fn not_installed() -> Response {
    let mut res = (
        StatusCode::NOT_FOUND,
        "管理后台尚未安装：未找到前端静态资源目录（AIRHAND_CONTROL_ADMIN_DIR）",
    )
        .into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rejects_traversal_and_separators() {
        assert_eq!(sanitize(""), Some(PathBuf::new()));
        assert_eq!(sanitize("devices"), Some(PathBuf::from("devices")));
        assert_eq!(sanitize("assets/app.js"), Some(PathBuf::from("assets").join("app.js")));
        assert_eq!(sanitize("./a//b"), Some(PathBuf::from("a").join("b")));
        assert_eq!(sanitize("../secret"), None);
        assert_eq!(sanitize("assets/../../secret"), None);
        assert_eq!(sanitize("a\\b"), None);
    }

    #[test]
    fn mime_types_cover_spa_assets() {
        assert_eq!(mime_for(Path::new("index.html")), "text/html; charset=utf-8");
        assert_eq!(mime_for(Path::new("assets/x-abc.js")), "text/javascript; charset=utf-8");
        assert_eq!(mime_for(Path::new("assets/x-abc.css")), "text/css; charset=utf-8");
        assert_eq!(mime_for(Path::new("logo.svg")), "image/svg+xml");
        assert_eq!(mime_for(Path::new("blob.bin")), "application/octet-stream");
    }
}
