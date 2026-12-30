-- 实例级设置（全局，管理后台「设置 → 系统」维护；键值 JSON；不再用环境变量）
CREATE TABLE IF NOT EXISTS instance_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL CHECK (json_valid(value_json)),
  updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO schema_migrations(version, name, applied_at)
VALUES (2, '0002_instance_settings', CAST(strftime('%s','now') AS INTEGER) * 1000);
