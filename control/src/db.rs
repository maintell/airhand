//! SQLite 连接与迁移。

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::Connection;

const MIGRATION_0001: &str = include_str!("../migrations/0001_init.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_instance_settings.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_agent.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_agent_workbench.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_workbench_modes.sql");
const MIGRATION_0006: &str = include_str!("../migrations/0006_client_access.sql");
const MIGRATION_0007: &str = include_str!("../migrations/0007_console_gate.sql");

#[derive(Clone)]
pub struct Db {
    inner: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("can't create {}", parent.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("can't open {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(MIGRATION_0001)
            .context("applying schema migration 0001_init")?;
        conn.execute_batch(MIGRATION_0002)
            .context("applying schema migration 0002_instance_settings")?;
        conn.execute_batch(MIGRATION_0003)
            .context("applying schema migration 0003_agent")?;
        conn.execute_batch(MIGRATION_0004)
            .context("applying schema migration 0004_agent_workbench")?;
        conn.execute_batch(MIGRATION_0005)
            .context("applying schema migration 0005_workbench_modes")?;
        // 0005 的列变更用 ADD COLUMN 完成（SQLite 无 IF NOT EXISTS，先查表结构）
        ensure_column(&conn, "agent_tasks", "mode", "TEXT NOT NULL DEFAULT 'ask'")?;
        ensure_column(&conn, "agent_tasks", "paused", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "agent_tasks", "deadline_at", "INTEGER")?;
        ensure_column(&conn, "agent_tasks", "token_budget", "INTEGER NOT NULL DEFAULT 50000")?;
        ensure_column(&conn, "agent_tasks", "tokens_used", "INTEGER NOT NULL DEFAULT 0")?;
        // 0006 客户端自动接入：6 位 ID / 上报字段 / token 绑定
        ensure_column(&conn, "devices", "short_code", "TEXT")?;
        ensure_column(&conn, "devices", "identity", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&conn, "devices", "remark", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&conn, "devices", "network_json", "TEXT NOT NULL DEFAULT '[]'")?;
        ensure_column(&conn, "devices", "windows_build", "TEXT NOT NULL DEFAULT ''")?;
        // 0007 设备硬件标识：按物理网卡 MAC + 主机名复用原设备和 6 位 ID
        ensure_column(&conn, "devices", "macs_json", "TEXT NOT NULL DEFAULT '[]'")?;
        ensure_column(&conn, "device_enrollments", "macs_json", "TEXT NOT NULL DEFAULT '[]'")?;
        ensure_column(&conn, "api_tokens", "role", "TEXT NOT NULL DEFAULT 'tenant_user'")?;
        ensure_column(&conn, "api_tokens", "identity", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&conn, "api_tokens", "remark", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&conn, "api_tokens", "tenant_ids_json", "TEXT NOT NULL DEFAULT '[]'")?;
        ensure_column(&conn, "api_tokens", "token_prefix", "TEXT NOT NULL DEFAULT ''")?;
        conn.execute_batch(MIGRATION_0006)
            .context("applying schema migration 0006_client_access")?;
        conn.execute_batch(MIGRATION_0007)
            .context("applying schema migration 0007_console_gate")?;
        crate::client_access::ensure_guest_tenant(&conn)?;
        crate::client_access::backfill_short_codes(&conn)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 在单个事务中执行；闭包返回 Err 时回滚。
    pub fn tx<T>(&self, f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>) -> Result<T> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }
}

fn ensure_column(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut exists = false;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            exists = true;
            break;
        }
    }
    drop(rows);
    drop(stmt);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
            .with_context(|| format!("adding column {table}.{column}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_creates_expected_tables() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 7);
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for expected in [
            "tenants",
            "users",
            "roles",
            "role_permissions",
            "user_roles",
            "admin_sessions",
            "devices",
            "device_enrollments",
            "device_certificates",
            "policies",
            "approvals",
            "session_grants",
            "sessions",
            "audit_events",
            "audit_anchors",
            "audit_sinks",
            "relay_nodes",
            "control_events",
            "instance_settings",
            "agent_conversations",
            "agent_messages",
            "agent_actions",
            "agent_tasks",
            "agent_task_steps",
            "device_token_bindings",
            "console_launch_tickets",
            "console_sessions",
        ] {
            assert!(tables.iter().any(|t| t == expected), "missing table {expected}");
        }
    }
}
