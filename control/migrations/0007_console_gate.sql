-- 网页控制台门禁：只能从管理端发起的一次性启动票据 + 与管理员登录会话绑定的控制台会话
CREATE TABLE IF NOT EXISTS console_launch_tickets (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  admin_session_id TEXT NOT NULL REFERENCES admin_sessions(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_console_launch_tickets_expires ON console_launch_tickets(expires_at);

CREATE TABLE IF NOT EXISTS console_sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  admin_session_id TEXT NOT NULL REFERENCES admin_sessions(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_console_sessions_admin ON console_sessions(admin_session_id);

INSERT OR IGNORE INTO schema_migrations(version, name, applied_at)
VALUES (7, '0007_console_gate', CAST(strftime('%s','now') AS INTEGER) * 1000);
