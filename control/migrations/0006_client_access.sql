-- 客户端自动接入 / 6 位设备 ID / 租户 token 提权模型
-- 新增列由 db.rs 的 ensure_column 补齐，这里建表和索引。
CREATE TABLE IF NOT EXISTS device_token_bindings (
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  token_id TEXT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  authorized_tenants_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(authorized_tenants_json)),
  identity TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  verified_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_token_bindings_token ON device_token_bindings(token_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_devices_short_code ON devices(short_code)
  WHERE short_code IS NOT NULL AND short_code <> '';

INSERT OR IGNORE INTO schema_migrations(version, name, applied_at)
VALUES (6, '0006_client_access', CAST(strftime('%s','now') AS INTEGER) * 1000);
