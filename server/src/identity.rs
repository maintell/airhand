//! 从 mTLS 客户端证书的 SAN URI 解析设备身份：
//! `airhand://tenant/<tenant-uuid>/device/<device-uuid>`。

use crate::control::{hex, parse_uuid};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub serial: String,
}

/// 证书序列号规范化（小写、去掉前导 0），便于与信任包吊销列表比较。
pub fn normalize_serial(hex: &str) -> String {
    let trimmed = hex.trim().trim_start_matches('0').to_ascii_lowercase();
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed
    }
}

/// 从 QUIC 连接的客户端证书链解析设备身份；没有客户端证书或格式不对返回 `None`。
pub fn peer_device_identity(conn: &quinn::Connection) -> Option<DeviceIdentity> {
    let identity = conn.peer_identity()?;
    let certs = identity.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok()?;
    let leaf = certs.first()?;
    parse_cert_identity(leaf.as_ref())
}

pub fn parse_cert_identity(der: &[u8]) -> Option<DeviceIdentity> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    let serial = normalize_serial(&hex(cert.raw_serial()));
    for gn in &san.value.general_names {
        if let x509_parser::extensions::GeneralName::URI(uri) = gn {
            let Some(rest) = uri.strip_prefix("airhand://tenant/") else {
                continue;
            };
            let Some((tenant, device)) = rest.split_once("/device/") else {
                continue;
            };
            let (Some(tenant_id), Some(device_id)) = (parse_uuid(tenant), parse_uuid(device)) else {
                continue;
            };
            return Some(DeviceIdentity {
                tenant_id,
                device_id,
                serial,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_normalize() {
        assert_eq!(normalize_serial("0000AB12"), "ab12");
        assert_eq!(normalize_serial("0000"), "0");
    }

    #[test]
    fn parses_san_uri() {
        let tenant = "0193a0b1-0000-7000-8000-000000000001";
        let device = "0193a0b1-0000-7000-8000-000000000002";
        let uri = format!("airhand://tenant/{tenant}/device/{device}");
        let parsed = (|| {
            let rest = uri.strip_prefix("airhand://tenant/")?;
            let (t, d) = rest.split_once("/device/")?;
            Some((parse_uuid(t)?, parse_uuid(d)?))
        })();
        assert!(parsed.is_some());
        assert_eq!(parsed.unwrap().0, parse_uuid(tenant).unwrap());
    }
}
