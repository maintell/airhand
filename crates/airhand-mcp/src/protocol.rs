use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

pub const MODERN_VERSION: &str = "2026-07-28";
pub const LEGACY_VERSIONS: [&str; 2] = ["2025-11-25", "2025-06-18"];
pub const SUPPORTED_VERSIONS: [&str; 3] = [MODERN_VERSION, "2025-11-25", "2025-06-18"];
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const HEADER_MISMATCH: i64 = -32020;
pub const UNSUPPORTED_VERSION: i64 = -32022;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    Modern,
    Legacy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
    pub fn parse_error(detail: impl std::fmt::Display) -> Self {
        Self::new(-32700, format!("Parse error: {detail}"))
    }
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(-32600, message)
    }
    pub fn method_not_found(method: &str) -> Self {
        Self::new(-32601, format!("Method not found: {method}"))
    }
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
    pub fn header_mismatch(message: impl Into<String>) -> Self {
        Self::new(HEADER_MISMATCH, message)
    }
    pub fn unsupported_version(requested: &str) -> Self {
        Self::new(UNSUPPORTED_VERSION, format!("Unsupported protocol version: {requested}"))
            .with_data(json!({"supported": SUPPORTED_VERSIONS, "requested": requested}))
    }
    pub fn to_json(&self) -> Value {
        let mut e = json!({"code": self.code, "message": self.message});
        if let Some(d) = &self.data {
            e["data"] = d.clone();
        }
        e
    }
}

pub enum Kind<'a> {
    Request {
        id: &'a Value,
        method: &'a str,
        params: &'a Value,
    },
    Notification {
        method: &'a str,
        params: &'a Value,
    },
}

static EMPTY_PARAMS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();

/// params 缺失或为 null 时当作空对象
pub fn params_of(v: &Value) -> &Value {
    v.get("params")
        .filter(|p| !p.is_null())
        .unwrap_or_else(|| EMPTY_PARAMS.get_or_init(|| json!({})))
}

pub fn classify(v: &Value) -> Result<Kind<'_>, RpcError> {
    let Some(obj) = v.as_object() else {
        return Err(RpcError::invalid_request("a JSON-RPC message must be an object"));
    };
    if obj.get("jsonrpc") != Some(&json!("2.0")) {
        return Err(RpcError::invalid_request("jsonrpc must be \"2.0\""));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err(RpcError::invalid_request("a client message must have a method"));
    };
    let params = params_of(v);
    if let Some(id) = obj.get("id") {
        Ok(Kind::Request { id, method, params })
    } else {
        Ok(Kind::Notification { method, params })
    }
}

pub fn body_version(params: &Value) -> Option<&str> {
    params.get("_meta").and_then(|m| m.get(META_VERSION)).and_then(Value::as_str)
}

/// stdio：没有 HTTP 头，每请求按方法和 `_meta` 判定
pub fn stdio_era(v: &Value) -> Result<Era, RpcError> {
    let method = v.get("method").and_then(Value::as_str).unwrap_or("");
    detect_era(method, None, body_version(params_of(v)))
}

pub fn detect_era(method: &str, header_version: Option<&str>, body_version: Option<&str>) -> Result<Era, RpcError> {
    if method == "initialize" {
        return Ok(Era::Legacy);
    }
    if method == "server/discover" {
        return Ok(Era::Modern);
    }
    if let Some(h) = header_version
        && !SUPPORTED_VERSIONS.contains(&h)
    {
        return Err(RpcError::unsupported_version(h));
    }
    if let Some(b) = body_version
        && !SUPPORTED_VERSIONS.contains(&b)
    {
        return Err(RpcError::unsupported_version(b));
    }
    if header_version == Some(MODERN_VERSION) || body_version == Some(MODERN_VERSION) {
        return Ok(Era::Modern);
    }
    Ok(Era::Legacy)
}

pub fn decode_header_name(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix("=?base64?").and_then(|s| s.strip_suffix("?=")) {
        let bytes = STANDARD.decode(inner).ok()?;
        return String::from_utf8(bytes).ok();
    }
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(raw.to_string())
}

/// `get(name)` 用不区分大小写的头名查找，值需已解码为 UTF-8
pub fn validate_modern_headers<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
    method: &str,
    params: &Value,
) -> Result<(), RpcError> {
    let hv = get("mcp-protocol-version");
    let bv = body_version(params);
    if hv != Some(MODERN_VERSION) || bv != Some(MODERN_VERSION) {
        return Err(RpcError::header_mismatch(format!(
            "MCP-Protocol-Version header {:?} does not match body protocolVersion {:?}",
            hv, bv
        )));
    }
    if get("mcp-method") != Some(method) {
        return Err(RpcError::header_mismatch(format!(
            "Mcp-Method header {:?} does not match method {method:?}",
            get("mcp-method")
        )));
    }
    if method == "tools/call" {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let Some(hn) = get("mcp-name").and_then(decode_header_name) else {
            return Err(RpcError::header_mismatch("Mcp-Name header is missing or malformed"));
        };
        if hn != name {
            return Err(RpcError::header_mismatch(format!(
                "Mcp-Name header {hn:?} does not match tool name {name:?}"
            )));
        }
    }
    Ok(())
}

pub fn response(id: &Value, outcome: Result<Value, RpcError>) -> Value {
    match outcome {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(err) => json!({"jsonrpc": "2.0", "id": id, "error": err.to_json()}),
    }
}

pub fn error_response(id: Option<&Value>, err: &RpcError) -> Value {
    json!({"jsonrpc": "2.0", "id": id.cloned().unwrap_or(Value::Null), "error": err.to_json()})
}

pub fn initialize_result(requested: Option<&str>, version: &str) -> Value {
    let chosen = requested.filter(|v| LEGACY_VERSIONS.contains(v)).unwrap_or("2025-11-25");
    json!({
        "protocolVersion": chosen,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "airhand", "version": version }
    })
}

pub fn add_complete(result: &mut Value, version: &str) {
    result["resultType"] = json!("complete");
    result["_meta"] = json!({ META_SERVER_INFO: { "name": "airhand", "version": version } });
}

pub fn add_complete_if_modern(result: &mut Value, era: Era, version: &str) {
    if era == Era::Modern {
        add_complete(result, version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    #[test]
    fn era_detection_covers_modern_legacy_and_unknown() {
        assert_eq!(stdio_era(&json!({"method": "initialize"})).unwrap(), Era::Legacy);
        assert_eq!(stdio_era(&json!({"method": "server/discover"})).unwrap(), Era::Modern);
        assert_eq!(stdio_era(&json!({"method": "tools/list"})).unwrap(), Era::Legacy);
        assert_eq!(
            stdio_era(&json!({"method": "tools/list", "params": {"_meta": {META_VERSION: MODERN_VERSION}}})).unwrap(),
            Era::Modern
        );
        let err = stdio_era(&json!({"method": "tools/list", "params": {"_meta": {META_VERSION: "1999-01-01"}}})).unwrap_err();
        assert_eq!(err.code, -32022);
        assert_eq!(err.data.unwrap()["supported"], json!(SUPPORTED_VERSIONS));
    }

    #[test]
    fn modern_headers_must_match_body() {
        let params = json!({"_meta": {META_VERSION: MODERN_VERSION}, "name": "airhand_exec"});
        let get = |k: &str| match k {
            "mcp-protocol-version" => Some(MODERN_VERSION),
            "mcp-method" => Some("tools/call"),
            "mcp-name" => Some("airhand_exec"),
            _ => None,
        };
        assert!(validate_modern_headers(get, "tools/call", &params).is_ok());
        let wrong = validate_modern_headers(
            |k: &str| match k {
                "mcp-protocol-version" => Some("2025-06-18"),
                "mcp-method" => Some("tools/call"),
                "mcp-name" => Some("airhand_exec"),
                _ => None,
            },
            "tools/call",
            &params,
        )
        .unwrap_err();
        assert_eq!(wrong.code, -32020);
        let no_name = validate_modern_headers(
            |k: &str| match k {
                "mcp-protocol-version" => Some(MODERN_VERSION),
                "mcp-method" => Some("tools/call"),
                _ => None,
            },
            "tools/call",
            &json!({"_meta": {META_VERSION: MODERN_VERSION}, "name": "x"}),
        )
        .unwrap_err();
        assert_eq!(no_name.code, -32020);
    }

    #[test]
    fn base64_header_name_sentinel_decodes() {
        let raw = format!("=?base64?{}?=", STANDARD.encode("工具"));
        assert_eq!(decode_header_name(&raw).unwrap(), "工具");
        assert_eq!(decode_header_name("airhand_exec").unwrap(), "airhand_exec");
        assert!(decode_header_name("=?base64?@@?=").is_none());
    }

    #[test]
    fn initialize_echoes_supported_legacy_version() {
        let v = initialize_result(Some("2025-06-18"), "0.5.8");
        assert_eq!(v["protocolVersion"], "2025-06-18");
        assert_eq!(v["capabilities"], json!({"tools": {}}));
        assert_eq!(v["serverInfo"], json!({"name": "airhand", "version": "0.5.8"}));
        assert_eq!(initialize_result(Some("2024-11-05"), "0.5.8")["protocolVersion"], "2025-11-25");
    }

    #[test]
    fn complete_result_adds_type_and_server_info() {
        let mut r = json!({"tools": []});
        add_complete(&mut r, "0.5.8");
        assert_eq!(r["resultType"], "complete");
        assert_eq!(r["_meta"][META_SERVER_INFO], json!({"name": "airhand", "version": "0.5.8"}));
    }
}
