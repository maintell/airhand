-- Airhand control plane schema, version 1 (2026-12-28)
-- See docs/superpowers/specs/2026-12-28-control-plane-schema-design.md

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  settings_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(settings_json)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  idp_subject TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  password_hash TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_login_at INTEGER,
  UNIQUE (tenant_id, email),
  UNIQUE (tenant_id, idp_subject)
);

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  PRIMARY KEY (role_id, permission)
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  granted_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id BLOB NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(transports)),
  name TEXT NOT NULL DEFAULT '',
  aaguid TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  step_up_until INTEGER
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(user_id, expires_at);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  token_hash BLOB NOT NULL UNIQUE,
  permissions_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(permissions_json)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  last_used_at INTEGER,
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS device_groups (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  parent_id TEXT REFERENCES device_groups(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (tenant_id, parent_id, name)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_device_groups_top
  ON device_groups(tenant_id, name) WHERE parent_id IS NULL;

CREATE TABLE IF NOT EXISTS enrollment_challenges (
  id TEXT PRIMARY KEY,
  nonce BLOB NOT NULL,
  device_public_key_spki BLOB NOT NULL,
  source_ip TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_enroll_challenges_exp ON enrollment_challenges(expires_at);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  client_version TEXT NOT NULL DEFAULT '',
  device_class TEXT NOT NULL CHECK (device_class IN ('host','controller','web','agent')),
  management_mode TEXT NOT NULL DEFAULT 'managed' CHECK (management_mode IN ('managed','byod')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','revoked')),
  group_id TEXT REFERENCES device_groups(id) ON DELETE SET NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  tags_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags_json)),
  public_key_spki BLOB NOT NULL,
  audit_public_key BLOB NOT NULL,
  cert_serial TEXT,
  cert_fingerprint_sha256 TEXT,
  cert_not_after INTEGER,
  posture_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(posture_json)),
  last_seen_at INTEGER,
  last_ip TEXT,
  approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  approved_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_tenant_status ON devices(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_devices_tenant_class ON devices(tenant_id, device_class);
CREATE INDEX IF NOT EXISTS idx_devices_group ON devices(group_id);

CREATE TABLE IF NOT EXISTS device_enrollments (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id TEXT,
  device_class TEXT NOT NULL CHECK (device_class IN ('host','controller','web','agent')),
  display_name TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  client_version TEXT NOT NULL DEFAULT '',
  public_key_spki BLOB NOT NULL,
  audit_public_key BLOB NOT NULL,
  csr_pem TEXT NOT NULL,
  challenge_id TEXT REFERENCES enrollment_challenges(id) ON DELETE SET NULL,
  source_ip TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','expired')),
  group_id TEXT REFERENCES device_groups(id) ON DELETE SET NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at INTEGER,
  review_reason TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enrollments_tenant_status
  ON device_enrollments(tenant_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_enrollments_device ON device_enrollments(device_id);

CREATE TABLE IF NOT EXISTS device_certificates (
  serial TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  cert_pem TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid','revoked','expired')),
  revoked_at INTEGER,
  revocation_reason TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_certs_device ON device_certificates(device_id, status);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  priority INTEGER NOT NULL DEFAULT 100,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('all','role','user')),
  subject_id TEXT,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('all','class','group','device')),
  target_id TEXT,
  target_class TEXT,
  scopes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(scopes_json)),
  deny_scopes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(deny_scopes_json)),
  conditions_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(conditions_json)),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK ((subject_kind = 'all' AND subject_id IS NULL) OR (subject_kind <> 'all' AND subject_id IS NOT NULL)),
  CHECK (
    (target_kind = 'all' AND target_id IS NULL AND target_class IS NULL) OR
    (target_kind = 'class' AND target_id IS NULL AND target_class IN ('host','controller','web','agent')) OR
    (target_kind IN ('group','device') AND target_id IS NOT NULL)
  )
);
CREATE INDEX IF NOT EXISTS idx_policies_tenant ON policies(tenant_id, enabled);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('connect','action')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','expired','cancelled')),
  requested_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  requested_by_device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
  target_device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
  session_id INTEGER,
  requested_scopes INTEGER NOT NULL DEFAULT 0,
  action_json TEXT CHECK (action_json IS NULL OR json_valid(action_json)),
  context_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(context_json)),
  reason TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  decided_at INTEGER,
  decision_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals(tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS session_grants (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  session_id INTEGER NOT NULL,
  controller_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  controller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  scopes INTEGER NOT NULL,
  flags INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'issued' CHECK (status IN ('issued','active','expired','revoked')),
  approval_id TEXT REFERENCES approvals(id) ON DELETE SET NULL,
  issued_at INTEGER NOT NULL,
  connect_deadline_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  revoked_at INTEGER,
  issuer_key_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grants_session ON session_grants(session_id);
CREATE INDEX IF NOT EXISTS idx_grants_target ON session_grants(target_device_id, issued_at);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  grant_id TEXT NOT NULL,
  controller_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  controller_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  target_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  requested_scopes INTEGER NOT NULL DEFAULT 0,
  granted_scopes INTEGER NOT NULL DEFAULT 0,
  route TEXT NOT NULL DEFAULT 'pending' CHECK (route IN ('pending','relay','direct')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','closed','denied')),
  deny_reason TEXT,
  force_relay INTEGER NOT NULL DEFAULT 0 CHECK (force_relay IN (0,1)),
  started_at INTEGER,
  ended_at INTEGER,
  bytes_from_controller INTEGER NOT NULL DEFAULT 0,
  bytes_from_host INTEGER NOT NULL DEFAULT 0,
  end_reason TEXT,
  controller_ip TEXT,
  relay_node TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant_created ON sessions(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_target_status ON sessions(target_device_id, status);
CREATE INDEX IF NOT EXISTS idx_sessions_controller_user ON sessions(controller_user_id, created_at);

CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('auth','connection','session','admin','agent','policy')),
  event_type TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user','device','agent','system')),
  actor_user_id TEXT,
  actor_device_id TEXT,
  agent_id TEXT,
  target_device_id TEXT,
  session_id INTEGER,
  grant_id TEXT,
  scope TEXT,
  action TEXT,
  resource TEXT,
  result TEXT NOT NULL CHECK (result IN ('success','denied','error','info')),
  risk TEXT NOT NULL DEFAULT 'low' CHECK (risk IN ('low','medium','high','critical')),
  reason_code TEXT,
  detail_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(detail_json)),
  approval_id TEXT,
  permit_id TEXT,
  source_ip TEXT,
  device_seq INTEGER,
  prev_hash BLOB,
  hash BLOB NOT NULL,
  signature BLOB,
  signer_device_id TEXT,
  abnormal INTEGER NOT NULL DEFAULT 0 CHECK (abnormal IN (0,1))
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_events(tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_cat_ts ON audit_events(tenant_id, category, ts);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(tenant_id, session_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_target_ts ON audit_events(tenant_id, target_device_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor_user_ts ON audit_events(tenant_id, actor_user_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_device_seq ON audit_events(signer_device_id, device_seq);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE IF NOT EXISTS audit_anchors (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period_start INTEGER NOT NULL,
  period_end INTEGER NOT NULL,
  first_seq INTEGER NOT NULL,
  last_seq INTEGER NOT NULL,
  last_hash BLOB NOT NULL,
  merkle_root BLOB NOT NULL,
  signature BLOB NOT NULL,
  signer_key_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, period_start, period_end)
);

CREATE TABLE IF NOT EXISTS audit_sinks (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('syslog','webhook','otlp')),
  endpoint TEXT NOT NULL,
  secret_encrypted BLOB,
  filter_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(filter_json)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_success_at INTEGER,
  last_error TEXT,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS relay_nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  endpoint TEXT NOT NULL,
  cert_serial TEXT,
  version TEXT,
  status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online','offline','disabled')),
  last_heartbeat_at INTEGER,
  registered_at INTEGER NOT NULL
);

-- Internal long-poll event stream for relay nodes (cursors are seq values).
CREATE TABLE IF NOT EXISTS control_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT,
  relay_id TEXT,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_control_events_relay ON control_events(relay_id, seq);

INSERT OR IGNORE INTO schema_migrations(version, name, applied_at)
VALUES (1, '0001_init', CAST(strftime('%s','now') AS INTEGER) * 1000);
