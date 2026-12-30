//! 实例级设置：控制面全局配置（控制面名称、中继地址/指纹、网页控制台入口、证书 SAN 等）。
//!
//! 配置一律存数据库、由管理后台「设置 → 系统」维护，不读取环境变量。

use rusqlite::Connection;
use serde_json::{Map, Value, json};

use crate::ids::now_ms;

pub const DEFAULT_CONSOLE_PATH: &str = "/console/";
pub const DEFAULT_CONTROL_PLANE_NAME: &str = "Airhand Control";

fn raw(conn: &Connection, key: &str) -> Option<Value> {
    conn.query_row(
        "SELECT value_json FROM instance_settings WHERE key=?1",
        [key],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| serde_json::from_str(&s).ok())
}

pub fn set_value(conn: &Connection, key: &str, value: &Value) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO instance_settings(key, value_json, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
        rusqlite::params![key, value.to_string(), now_ms()],
    )?;
    Ok(())
}

fn string_array(v: Option<Value>) -> Vec<String> {
    v.and_then(|v| v.as_array().cloned())
        .map(|a| {
            a.into_iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

/// 合并默认值后的实例设置（API 输出形态）。
pub fn instance_settings(conn: &Connection) -> Value {
    let name = raw(conn, "controlPlaneName")
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CONTROL_PLANE_NAME.to_string());
    let cert_names = {
        let v = string_array(raw(conn, "certNames"));
        if v.is_empty() {
            vec!["localhost".to_string()]
        } else {
            v
        }
    };
    let relay = raw(conn, "relay").unwrap_or_else(|| json!({}));
    let console = raw(conn, "console").unwrap_or_else(|| json!({}));
    json!({
        "controlPlaneName": name,
        "certNames": cert_names,
        "relay": {
            "endpoint": relay.get("endpoint").and_then(Value::as_str).unwrap_or(""),
            "fingerprint": relay.get("fingerprint").and_then(Value::as_str).unwrap_or(""),
        },
        "console": {
            "enabled": console.get("enabled").and_then(Value::as_bool).unwrap_or(false),
            "path": console.get("path").and_then(Value::as_str).unwrap_or(DEFAULT_CONSOLE_PATH),
            "upstreamUrl": console.get("upstreamUrl").and_then(Value::as_str).unwrap_or(""),
            "allowedOrigins": string_array(console.get("allowedOrigins").cloned()),
        }
    })
}

pub fn control_plane_name(conn: &Connection, fallback: &str) -> String {
    raw(conn, "controlPlaneName")
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

pub fn cert_names(conn: &Connection, fallback: &[String]) -> Vec<String> {
    let v = string_array(raw(conn, "certNames"));
    if v.is_empty() {
        fallback.to_vec()
    } else {
        v
    }
}

/// 首次启动/升级时把引导默认值写进实例设置（已有值不覆盖）。
pub fn seed_instance(conn: &Connection, control_plane_name: &str, cert_names: &[String]) -> rusqlite::Result<()> {
    if raw(conn, "controlPlaneName").is_none() {
        let name = if control_plane_name.trim().is_empty() {
            DEFAULT_CONTROL_PLANE_NAME
        } else {
            control_plane_name
        };
        set_value(conn, "controlPlaneName", &json!(name))?;
    }
    if raw(conn, "certNames").is_none() && !cert_names.is_empty() {
        set_value(conn, "certNames", &json!(cert_names))?;
    }
    if raw(conn, "relay").is_none() {
        set_value(conn, "relay", &json!({"endpoint": "", "fingerprint": ""}))?;
    }
    if raw(conn, "console").is_none() {
        set_value(
            conn,
            "console",
            &json!({"enabled": false, "path": DEFAULT_CONSOLE_PATH, "upstreamUrl": "", "allowedOrigins": []}),
        )?;
    }
    Ok(())
}

fn as_str_map<'a>(v: &'a Value, allowed: &[&str], field: &str) -> Result<&'a Map<String, Value>, String> {
    let obj = v.as_object().ok_or_else(|| format!("{field} must be an object"))?;
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown field {field}.{k}"));
        }
    }
    Ok(obj)
}

fn validate_endpoint(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.contains("://") || s.contains('/') || s.contains(char::is_whitespace) {
        return Err("relay.endpoint must be host:port".into());
    }
    let Some((host, port)) = s.rsplit_once(':') else {
        return Err("relay.endpoint must be host:port".into());
    };
    if host.is_empty() || port.parse::<u16>().is_err() {
        return Err("relay.endpoint must be host:port".into());
    }
    Ok(format!("{host}:{port}"))
}

fn validate_fingerprint(s: &str) -> Result<String, String> {
    let clean: String = s.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Ok(String::new());
    }
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("relay.fingerprint must be 64 hex digits".into());
    }
    Ok(clean.to_ascii_lowercase())
}

fn validate_console_path(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() || !s.starts_with('/') || s.starts_with("//") || s.contains("//") || s.contains(char::is_whitespace) || s.len() > 64 {
        return Err("console.path must be an absolute path like /console/".into());
    }
    if s == "/" {
        return Err("console.path cannot be /".into());
    }
    let mut out = s.trim_end_matches('/').to_string();
    out.push('/');
    Ok(out)
}

fn validate_upstream_url(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if !(s.starts_with("http://") || s.starts_with("https://")) || s.contains(char::is_whitespace) {
        return Err("console.upstreamUrl must be an http(s) URL".into());
    }
    Ok(s.trim_end_matches('/').to_string())
}

fn validate_origin(s: &str) -> Result<String, String> {
    let s = s.trim();
    if !(s.starts_with("http://") || s.starts_with("https://")) || s.contains(char::is_whitespace) || s.ends_with('/') {
        return Err("console.allowedOrigins entries must be scheme://host[:port]".into());
    }
    Ok(s.to_string())
}

/// 校验并合入 PATCH 的实例设置；返回合并后的完整实例设置与本次修改的 key 列表。
pub fn patch_instance(conn: &Connection, patch: &Value) -> Result<(Value, Vec<String>), String> {
    let obj = patch.as_object().ok_or("settings body must be an object")?;
    let allowed = ["controlPlaneName", "certNames", "relay", "console"];
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown setting: {k}"));
        }
    }
    let mut changed = Vec::new();
    if let Some(v) = obj.get("controlPlaneName") {
        let name = v.as_str().ok_or("controlPlaneName must be a string")?.trim();
        if name.is_empty() || name.chars().count() > 100 {
            return Err("controlPlaneName must be 1..=100 characters".into());
        }
        set_value(conn, "controlPlaneName", &json!(name)).map_err(|e| e.to_string())?;
        changed.push("controlPlaneName".to_string());
    }
    if let Some(v) = obj.get("certNames") {
        let arr = v.as_array().ok_or("certNames must be an array of strings")?;
        if arr.is_empty() || arr.len() > 32 {
            return Err("certNames must contain 1..=32 entries".into());
        }
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or("certNames must be an array of strings")?.trim();
            if s.is_empty() || s.contains(',') || s.contains(char::is_whitespace) {
                return Err("certNames entries must be non-empty hostnames/IPs".into());
            }
            out.push(s.to_string());
        }
        set_value(conn, "certNames", &json!(out)).map_err(|e| e.to_string())?;
        changed.push("certNames".to_string());
    }
    if let Some(v) = obj.get("relay") {
        let m = as_str_map(v, &["endpoint", "fingerprint"], "relay")?;
        let mut relay = instance_settings(conn)["relay"].clone();
        if let Some(ep) = m.get("endpoint") {
            let ep = validate_endpoint(ep.as_str().ok_or("relay.endpoint must be a string")?)?;
            relay["endpoint"] = json!(ep);
        }
        if let Some(fp) = m.get("fingerprint") {
            let fp = validate_fingerprint(fp.as_str().ok_or("relay.fingerprint must be a string")?)?;
            relay["fingerprint"] = json!(fp);
        }
        set_value(conn, "relay", &relay).map_err(|e| e.to_string())?;
        changed.push("relay".to_string());
    }
    if let Some(v) = obj.get("console") {
        let m = as_str_map(v, &["enabled", "path", "upstreamUrl", "allowedOrigins"], "console")?;
        let mut console = instance_settings(conn)["console"].clone();
        if let Some(en) = m.get("enabled") {
            let b = en.as_bool().ok_or("console.enabled must be a boolean")?;
            console["enabled"] = json!(b);
        }
        if let Some(path) = m.get("path") {
            let p = validate_console_path(path.as_str().ok_or("console.path must be a string")?)?;
            console["path"] = json!(p);
        }
        if let Some(u) = m.get("upstreamUrl") {
            let u = validate_upstream_url(u.as_str().ok_or("console.upstreamUrl must be a string")?)?;
            console["upstreamUrl"] = json!(u);
        }
        if let Some(origins) = m.get("allowedOrigins") {
            let arr = origins.as_array().ok_or("console.allowedOrigins must be an array")?;
            if arr.len() > 32 {
                return Err("console.allowedOrigins allows at most 32 entries".into());
            }
            let mut out = Vec::with_capacity(arr.len());
            for o in arr {
                out.push(validate_origin(o.as_str().ok_or("console.allowedOrigins must be strings")?)?);
            }
            console["allowedOrigins"] = json!(out);
        }
        set_value(conn, "console", &console).map_err(|e| e.to_string())?;
        changed.push("console".to_string());
    }
    Ok((instance_settings(conn), changed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;

    #[test]
    fn defaults_and_patch_validation() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        seed_instance(&conn, "Airhand Control Test", &["localhost".into(), "47.100.42.54".into()]).unwrap();
        let s = instance_settings(&conn);
        assert_eq!(s["controlPlaneName"], "Airhand Control Test");
        assert_eq!(s["certNames"], json!(["localhost", "47.100.42.54"]));
        assert_eq!(s["relay"]["endpoint"], "");
        assert_eq!(s["console"]["enabled"], false);
        assert_eq!(s["console"]["path"], "/console/");

        let (merged, changed) = patch_instance(
            &conn,
            &json!({
                "relay": {"endpoint": "47.100.42.54:34434", "fingerprint": "93:62:61".to_string() + &"0".repeat(58)},
                "console": {"enabled": true, "upstreamUrl": "http://airhand-web-v11:8080/", "path": "/console"},
            }),
        )
        .unwrap();
        assert!(changed.contains(&"relay".to_string()) && changed.contains(&"console".to_string()));
        assert_eq!(merged["relay"]["endpoint"], "47.100.42.54:34434");
        assert_eq!(merged["relay"]["fingerprint"].as_str().unwrap().len(), 64);
        assert_eq!(merged["console"]["path"], "/console/");
        assert_eq!(merged["console"]["upstreamUrl"], "http://airhand-web-v11:8080");

        assert!(patch_instance(&conn, &json!({"bogus": 1})).is_err());
        assert!(patch_instance(&conn, &json!({"relay": {"endpoint": "http://x"}})).is_err());
        assert!(patch_instance(&conn, &json!({"relay": {"fingerprint": "abc"}})).is_err());
        assert!(patch_instance(&conn, &json!({"console": {"path": "/"}})).is_err());
        assert!(patch_instance(&conn, &json!({"console": {"upstreamUrl": "ftp://x"}})).is_err());
        assert!(patch_instance(&conn, &json!({"console": {"allowedOrigins": ["https://a/"]}})).is_err());
        // 重新 seed 不覆盖已有值
        seed_instance(&conn, "Other", &[]).unwrap();
        assert_eq!(instance_settings(&conn)["controlPlaneName"], "Airhand Control Test");
    }
}
