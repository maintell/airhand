//! 声明式授权策略引擎：主体/目标匹配、条件判断、并集允许减拒绝、最严格条件合并。

use std::net::IpAddr;

use airhand_proto::access::{parse_scope_names, scope_bit};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Conditions {
    #[serde(default)]
    pub require_host_consent: bool,
    #[serde(default)]
    pub require_admin_approval: bool,
    #[serde(default)]
    pub force_relay: bool,
    pub session_max_minutes: Option<i64>,
    pub max_concurrent_sessions: Option<i64>,
    #[serde(default)]
    pub source_cidrs: Vec<String>,
    #[serde(default)]
    pub time_windows: Vec<TimeWindow>,
    #[serde(default)]
    pub risk_requires_permit: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimeWindow {
    pub days: Vec<u8>,
    pub start: String,
    pub end: String,
    pub tz: String,
}

#[derive(Debug, Clone)]
pub struct DeviceRef {
    pub id: String,
    pub class: String,
    pub group_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchedPolicy {
    pub id: String,
    pub name: String,
    pub effect: String,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyDecision {
    /// 策略允许且未被拒绝的 scope 位图（尚未与 requested 求交）。
    pub grantable_bits: u64,
    pub allowed_bits: u64,
    pub denied_bits: u64,
    pub matched_policies: Vec<MatchedPolicy>,
    pub requires_host_consent: bool,
    pub requires_admin_approval: bool,
    pub force_relay: bool,
    pub max_session_minutes: Option<i64>,
    pub max_concurrent_sessions: Option<i64>,
    pub risk_requires_permit: Vec<String>,
}

pub fn validate_conditions(c: &Conditions) -> Result<(), String> {
    if let Some(v) = c.session_max_minutes
        && !(1..=720).contains(&v)
    {
        return Err("sessionMaxMinutes must be 1..=720".into());
    }
    if let Some(v) = c.max_concurrent_sessions
        && !(1..=64).contains(&v)
    {
        return Err("maxConcurrentSessions must be 1..=64".into());
    }
    for cidr in &c.source_cidrs {
        Cidr::parse(cidr)?;
    }
    for w in &c.time_windows {
        if w.days.is_empty() || w.days.iter().any(|d| !(1..=7).contains(d)) {
            return Err("timeWindows.days must contain 1..=7".into());
        }
        parse_hhmm(&w.start)?;
        parse_hhmm(&w.end)?;
        if tz_offset_minutes(&w.tz).is_none() {
            return Err(format!("unsupported timezone: {}", w.tz));
        }
    }
    for s in &c.risk_requires_permit {
        if scope_bit(s).is_none() {
            return Err(format!("unknown scope in riskRequiresPermit: {s}"));
        }
    }
    Ok(())
}

pub fn policy_from_row(
    _conn: &Connection,
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<serde_json::Value> {
    let scopes_json: String = row.get("scopes_json")?;
    let deny_json: String = row.get("deny_scopes_json")?;
    let cond_json: String = row.get("conditions_json")?;
    Ok(serde_json::json!({
        "id": row.get::<_, String>("id")?,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "name": row.get::<_, String>("name")?,
        "description": row.get::<_, String>("description")?,
        "enabled": row.get::<_, i64>("enabled")? != 0,
        "priority": row.get::<_, i64>("priority")?,
        "subjectKind": row.get::<_, String>("subject_kind")?,
        "subjectId": row.get::<_, Option<String>>("subject_id")?,
        "targetKind": row.get::<_, String>("target_kind")?,
        "targetId": row.get::<_, Option<String>>("target_id")?,
        "targetClass": row.get::<_, Option<String>>("target_class")?,
        "scopes": serde_json::from_str::<serde_json::Value>(&scopes_json).unwrap_or_default(),
        "denyScopes": serde_json::from_str::<serde_json::Value>(&deny_json).unwrap_or_default(),
        "conditions": serde_json::from_str::<serde_json::Value>(&cond_json).unwrap_or_default(),
        "createdBy": row.get::<_, Option<String>>("created_by")?,
        "createdAt": crate::ids::rfc3339(row.get::<_, i64>("created_at")?),
        "updatedAt": crate::ids::rfc3339(row.get::<_, i64>("updated_at")?),
    }))
}

pub fn evaluate(
    conn: &Connection,
    tenant_id: &str,
    user_id: &str,
    role_ids: &[String],
    target: &DeviceRef,
    requested_bits: u64,
    source_ip: Option<&str>,
    now_ms: i64,
) -> rusqlite::Result<PolicyDecision> {
    let mut allow_union: u64 = 0;
    let mut deny_union: u64 = 0;
    let mut decision = PolicyDecision::default();

    let mut stmt = conn.prepare(
        "SELECT id, name, subject_kind, subject_id, target_kind, target_id, target_class,
                scopes_json, deny_scopes_json, conditions_json
         FROM policies WHERE tenant_id = ?1 AND enabled = 1 ORDER BY priority, created_at",
    )?;
    let rows = stmt.query_map([tenant_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, String>(9)?,
        ))
    })?;
    for row in rows {
        let (
            id,
            name,
            subject_kind,
            subject_id,
            target_kind,
            target_id,
            target_class,
            scopes_json,
            deny_json,
            cond_json,
        ) = row?;
        let subject_match = match subject_kind.as_str() {
            "all" => true,
            "role" => subject_id
                .as_ref()
                .is_some_and(|sid| role_ids.iter().any(|r| r == sid)),
            "user" => subject_id.as_deref() == Some(user_id),
            _ => false,
        };
        if !subject_match {
            continue;
        }
        let target_match = match target_kind.as_str() {
            "all" => true,
            "class" => target_class.as_deref() == Some(target.class.as_str()),
            "group" => target_id.is_some() && target_id == target.group_id,
            "device" => target_id.as_deref() == Some(target.id.as_str()),
            _ => false,
        };
        if !target_match {
            continue;
        }
        let cond: Conditions = serde_json::from_str(&cond_json).unwrap_or_default();
        if !conditions_match(&cond, source_ip, now_ms) {
            continue;
        }
        let allow_names: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
        let deny_names: Vec<String> = serde_json::from_str(&deny_json).unwrap_or_default();
        let allow = parse_scope_names(&allow_names).unwrap_or(0);
        let deny = parse_scope_names(&deny_names).unwrap_or(0);
        let policy_allows = allow & !deny;
        let requested_allowed = requested_bits & policy_allows;
        if requested_allowed != 0 || (allow == 0 && !allow_names.is_empty()) {
            // 记录匹配（放宽：即使只匹配到 deny 也记录）
        }
        allow_union |= allow;
        deny_union |= deny;
        decision.matched_policies.push(MatchedPolicy {
            id,
            name,
            effect: if allow & !deny == 0 { "deny" } else { "allow" }.into(),
        });
        decision.requires_host_consent |= cond.require_host_consent;
        decision.requires_admin_approval |= cond.require_admin_approval;
        decision.force_relay |= cond.force_relay;
        if let Some(v) = cond.session_max_minutes {
            decision.max_session_minutes = Some(decision.max_session_minutes.map_or(v, |x| x.min(v)));
        }
        if let Some(v) = cond.max_concurrent_sessions {
            decision.max_concurrent_sessions =
                Some(decision.max_concurrent_sessions.map_or(v, |x| x.min(v)));
        }
        for s in cond.risk_requires_permit {
            if !decision.risk_requires_permit.contains(&s) {
                decision.risk_requires_permit.push(s);
            }
        }
    }
    decision.grantable_bits = allow_union & !deny_union;
    decision.allowed_bits = decision.grantable_bits & requested_bits;
    decision.denied_bits = requested_bits & !decision.grantable_bits;
    // 没有任何允许结果时也清空条件上的宽松标记（保持默认拒绝直观）
    if decision.matched_policies.is_empty() {
        decision.requires_host_consent = false;
        decision.requires_admin_approval = false;
    }
    Ok(decision)
}

pub fn conditions_match(cond: &Conditions, source_ip: Option<&str>, now_ms: i64) -> bool {
    if !cond.source_cidrs.is_empty() {
        let Some(ip) = source_ip.and_then(|s| s.parse::<IpAddr>().ok()) else {
            return false;
        };
        let ok = cond
            .source_cidrs
            .iter()
            .filter_map(|c| Cidr::parse(c).ok())
            .any(|c| c.contains(ip));
        if !ok {
            return false;
        }
    }
    for w in &cond.time_windows {
        if !time_window_matches(w, now_ms) {
            return false;
        }
    }
    true
}

fn time_window_matches(w: &TimeWindow, now_ms: i64) -> bool {
    let Some(offset) = tz_offset_minutes(&w.tz) else {
        return false;
    };
    let local = time::OffsetDateTime::from_unix_timestamp_nanos(now_ms as i128 * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        + time::Duration::minutes(offset as i64);
    let day = local.weekday().number_from_monday() as u8;
    if !w.days.contains(&day) {
        return false;
    }
    let (Ok(start), Ok(end)) = (parse_hhmm(&w.start), parse_hhmm(&w.end)) else {
        return false;
    };
    let mins = local.hour() as i64 * 60 + local.minute() as i64;
    if start <= end {
        mins >= start && mins < end
    } else {
        mins >= start || mins < end
    }
}

fn parse_hhmm(s: &str) -> Result<i64, String> {
    let (h, m) = s.split_once(':').ok_or_else(|| format!("bad time: {s}"))?;
    let h: i64 = h.parse().map_err(|_| format!("bad hour: {s}"))?;
    let m: i64 = m.parse().map_err(|_| format!("bad minute: {s}"))?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return Err(format!("time out of range: {s}"));
    }
    Ok(h * 60 + m)
}

pub fn tz_offset_minutes(tz: &str) -> Option<i32> {
    Some(match tz {
        "UTC" | "Etc/UTC" | "Europe/London" => 0,
        "Asia/Shanghai" | "Asia/Hong_Kong" | "Asia/Singapore" | "Asia/Taipei" => 480,
        "Asia/Tokyo" | "Asia/Seoul" => 540,
        "Europe/Berlin" | "Europe/Paris" => 60,
        "America/New_York" => -300,
        "America/Los_Angeles" => -480,
        _ => return None,
    })
}

#[derive(Debug, Clone)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().map_err(|_| "bad CIDR prefix".to_string())?),
            None => (s, if s.contains(':') { 128 } else { 32 }),
        };
        let net: IpAddr = addr.parse().map_err(|_| format!("bad CIDR address: {s}"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("CIDR prefix too large: {s}"));
        }
        Ok(Self { net, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => prefix_eq(&net.octets(), &ip.octets(), self.prefix),
            (IpAddr::V6(net), IpAddr::V6(ip)) => prefix_eq(&net.octets(), &ip.octets(), self.prefix),
            (IpAddr::V6(net), IpAddr::V4(ip)) => net.to_ipv4_mapped().is_some_and(|n| {
                prefix_eq(&n.octets(), &ip.octets(), self.prefix.saturating_sub(96))
            }),
            _ => false,
        }
    }
}

fn prefix_eq(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    let rem = prefix % 8;
    if full > a.len() {
        return false;
    }
    if a[..full] != b[..full] {
        return false;
    }
    if rem != 0 {
        let mask = 0xFFu8 << (8 - rem);
        if a[full] & mask != b[full] & mask {
            return false;
        }
    }
    true
}

#[allow(dead_code)]
pub fn default_requested_bits() -> u64 {
    airhand_proto::access::ALL_SCOPES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::ids::uuid_v7;

    fn setup_policy(conn: &Connection, tenant: &str, subject_kind: &str, subject_id: Option<&str>, target_kind: &str, target_id: Option<&str>, target_class: Option<&str>, scopes: &[&str], deny: &[&str], cond: Conditions) {
        conn.execute(
            "INSERT INTO policies(id, tenant_id, name, enabled, subject_kind, subject_id, target_kind, target_id, target_class, scopes_json, deny_scopes_json, conditions_json, created_at, updated_at)
             VALUES (?1,?2,?3,1,?4,?5,?6,?7,?8,?9,?10,?11,0,0)",
            rusqlite::params![
                uuid_v7(), tenant, "p", subject_kind, subject_id, target_kind, target_id, target_class,
                serde_json::to_string(scopes).unwrap(), serde_json::to_string(deny).unwrap(),
                serde_json::to_string(&cond).unwrap()
            ],
        ).unwrap();
    }

    #[test]
    fn evaluate_union_deny_and_conditions() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock();
        conn.execute("INSERT INTO tenants(id, slug, name, created_at, updated_at) VALUES ('t','t','T',0,0)", []).unwrap();
        let target = DeviceRef { id: "d1".into(), class: "host".into(), group_id: Some("g1".into()) };
        // 默认拒绝
        let d = evaluate(&conn, "t", "u1", &["r1".into()], &target, 1, Some("10.0.0.5"), 0).unwrap();
        assert_eq!(d.allowed_bits, 0);
        assert!(!d.requires_host_consent);

        setup_policy(&conn, "t", "role", Some("r1"), "group", Some("g1"), None, &["screen.view", "input.control", "file.write"], &["file.write"], Conditions { require_host_consent: true, session_max_minutes: Some(120), ..Default::default() });
        let d = evaluate(&conn, "t", "u1", &["r1".into()], &target, 1 | 2 | 16, Some("10.0.0.5"), 0).unwrap();
        assert_eq!(d.allowed_bits, 3);
        assert_eq!(d.denied_bits, 16);
        assert!(d.requires_host_consent);
        assert_eq!(d.max_session_minutes, Some(120));

        // sourceCidr 不满足跳过（独立角色 r2 只有带来源网段的策略）
        setup_policy(&conn, "t", "role", Some("r2"), "class", None, Some("host"), &["screen.view"], &[], Conditions {
            source_cidrs: vec!["10.0.0.0/8".into()],
            ..Default::default()
        });
        let d = evaluate(&conn, "t", "u2", &["r2".into()], &target, 1, Some("203.0.113.9"), 0).unwrap();
        assert_eq!(d.allowed_bits, 0);
        let d = evaluate(&conn, "t", "u2", &["r2".into()], &target, 1, Some("10.0.0.5"), 0).unwrap();
        assert_eq!(d.allowed_bits, 1);

        // 时间窗不满足跳过
        setup_policy(&conn, "t", "user", Some("u1"), "class", None, Some("host"), &["input.control"], &[], Conditions {
            time_windows: vec![TimeWindow { days: vec![1, 2, 3, 4, 5], start: "08:00".into(), end: "20:00".into(), tz: "Asia/Shanghai".into() }],
            ..Default::default()
        });
        // 1970-01-01 00:00 UTC = 08:00 Asia/Shanghai (Thursday)
        let d = evaluate(&conn, "t", "u1", &[], &target, 2, Some("10.0.0.5"), 0).unwrap();
        assert_eq!(d.allowed_bits, 2);
        // 23:00 UTC = 07:00 Asia/Shanghai
        let d = evaluate(&conn, "t", "u1", &[], &target, 2, Some("10.0.0.5"), 23 * 3600 * 1000).unwrap();
        assert_eq!(d.allowed_bits, 0);
    }

    #[test]
    fn cidr_and_conditions_validation() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.1.2.3".parse().unwrap()));
        let c = Cidr::parse("2001:db8::/32").unwrap();
        assert!(c.contains("2001:db8::1".parse().unwrap()));
        assert!(!c.contains("2001:db9::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(validate_conditions(&Conditions { time_windows: vec![TimeWindow { days: vec![1], start: "8:00".into(), end: "18:00".into(), tz: "Mars/Base".into() }], ..Default::default() }).is_err());
        assert!(validate_conditions(&Conditions { session_max_minutes: Some(0), ..Default::default() }).is_err());
    }
}
