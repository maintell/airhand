-- Agent L3 工作台：授权模式、暂停、截止时间与 token 预算（列由 db.rs 的 ensure_column 补齐）。
INSERT OR IGNORE INTO schema_migrations(version, name, applied_at)
VALUES (5, '0005_workbench_modes', CAST(strftime('%s','now') AS INTEGER) * 1000);
