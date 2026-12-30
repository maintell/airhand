//! 简单键值元数据（信任包版本等）。

use rusqlite::Connection;

pub fn get(conn: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    conn.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
        .optional()
}

pub fn set(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        rusqlite::params![key, value],
    )?;
    Ok(())
}

pub fn trust_version(conn: &Connection) -> rusqlite::Result<i64> {
    if let Some(v) = get(conn, "trust_version")? {
        return Ok(v.parse().unwrap_or(1));
    }
    set(conn, "trust_version", "1")?;
    Ok(1)
}

pub fn bump_trust_version(conn: &Connection) -> rusqlite::Result<i64> {
    let next = trust_version(conn)? + 1;
    set(conn, "trust_version", &next.to_string())?;
    Ok(next)
}

pub fn push_event(
    conn: &Connection,
    tenant_id: Option<&str>,
    relay_id: Option<&str>,
    event_type: &str,
    payload: serde_json::Value,
) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO control_events(tenant_id, relay_id, event_type, payload_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![
            tenant_id,
            relay_id,
            event_type,
            payload.to_string(),
            crate::ids::now_ms()
        ],
    )?;
    Ok(conn.last_insert_rowid())
}
