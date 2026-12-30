//! Scope 名称数组 ↔ 位图的 API 层辅助。

use airhand_proto::access::{parse_scope_names, scope_names};

pub fn names_to_bits(names: &[String]) -> Result<u64, crate::error::ApiError> {
    parse_scope_names(names).map_err(crate::error::ApiError::validation)
}

pub fn bits_to_names(bits: u64) -> Vec<String> {
    scope_names(bits).into_iter().map(|s| s.to_string()).collect()
}
