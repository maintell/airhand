use serde_json::Value;

use crate::error::{ToolError, ToolResult};

#[derive(Clone, Debug)]
pub struct Args(Value);

impl Args {
    pub fn new(v: Value) -> ToolResult<Self> {
        if v.is_null() {
            return Ok(Self(serde_json::json!({})));
        }
        if v.is_object() {
            Ok(Self(v))
        } else {
            Err(ToolError::invalid("arguments must be a JSON object"))
        }
    }
    fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key).filter(|v| !v.is_null())
    }
    pub fn str(&self, key: &str) -> ToolResult<&str> {
        self.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::invalid(format!("missing or invalid string argument `{key}`")))
    }
    pub fn opt_str(&self, key: &str) -> ToolResult<Option<&str>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v
                .as_str()
                .map(Some)
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a string"))),
        }
    }
    pub fn f64(&self, key: &str) -> ToolResult<f64> {
        self.get(key)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .ok_or_else(|| ToolError::invalid(format!("missing or invalid number argument `{key}`")))
    }
    pub fn u64_or(&self, key: &str, default: u64) -> ToolResult<u64> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v
                .as_u64()
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a non-negative integer"))),
        }
    }
    pub fn u32_or(&self, key: &str, default: u32) -> ToolResult<u32> {
        let v = self.u64_or(key, u64::from(default))?;
        u32::try_from(v).map_err(|_| ToolError::invalid(format!("`{key}` is too large")))
    }
    pub fn opt_u32(&self, key: &str) -> ToolResult<Option<u32>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a non-negative integer"))),
        }
    }
    pub fn u32(&self, key: &str) -> ToolResult<u32> {
        self.opt_u32(key)?
            .ok_or_else(|| ToolError::invalid(format!("missing integer argument `{key}`")))
    }
    /// Accept either a string (`"ctrl+shift"` / `"ctrl,shift"`) or an array of strings.
    pub fn str_list(&self, key: &str) -> ToolResult<Vec<String>> {
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(Value::String(s)) => {
                Ok(s.split(|c| c == '+' || c == ',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect())
            }
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a list of strings")))
                })
                .collect(),
            Some(_) => Err(ToolError::invalid(format!("`{key}` must be a string or a list of strings"))),
        }
    }
    pub fn bool_or(&self, key: &str, default: bool) -> ToolResult<bool> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a boolean"))),
        }
    }
    pub fn raw(&self) -> &Value {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn args_check_types_and_defaults() {
        let a = Args::new(json!({"code": "123456", "timeout_ms": 1500, "wait": true})).unwrap();
        assert_eq!(a.str("code").unwrap(), "123456");
        assert_eq!(a.u64_or("timeout_ms", 30000).unwrap(), 1500);
        assert_eq!(a.u64_or("missing", 30000).unwrap(), 30000);
        assert!(a.bool_or("wait", false).unwrap());
        assert_eq!(a.str("missing").unwrap_err().code, "invalid_argument");
        assert!(Args::new(json!([1, 2])).is_err());
        let a = Args::new(json!({"n": 7, "mods": ["ctrl", "shift"], "s": "alt+meta", "bad": 1})).unwrap();
        assert_eq!(a.u32("n").unwrap(), 7);
        assert!(a.u32("missing").is_err());
        assert_eq!(a.str_list("mods").unwrap(), vec!["ctrl", "shift"]);
        assert_eq!(a.str_list("s").unwrap(), vec!["alt", "meta"]);
        assert!(a.str_list("missing").unwrap().is_empty());
        assert!(a.str_list("bad").is_err());
    }
}
