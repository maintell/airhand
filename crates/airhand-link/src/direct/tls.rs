//! 直连 v2 的 QUIC 配置与证书。
//!
//! 优先使用控制面签发的设备证书（[`crate::net::LinkConfig::client_cert_pem`] 等配置）做 TLS 1.3 mTLS：
//! * 被控端（server）用信任包里的 `device CA` 校验控制端设备证书；
//! * 控制端（client）校验对端设备证书的 SAN URI `airhand://tenant/<t>/device/<id>` 等于本次会话
//!   `GrantTicket` 里的目标设备 ID（并校验到 `device CA`）。
//! 没有配置设备证书/CA 时退回到临时自签名证书 + 在控制通道交换指纹（旧开发/测试路径）。

use std::sync::Arc;
use std::time::Duration;

use airhand_proto::DIRECT_ALPN;
use anyhow::{Context, Result, anyhow};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};

/// 控制端连直连时用的服务器名
pub(crate) const SERVER_NAME: &str = "airhand";

/// 直连的传输参数（见原模块说明）
pub(crate) fn transport() -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(0));
    t.max_concurrent_uni_streams(VarInt::from_u32(256));
    t.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
    t.keep_alive_interval(Some(Duration::from_secs(1)));
    t.initial_rtt(Duration::from_millis(100));
    t.stream_receive_window(VarInt::from_u32(16 * 1024 * 1024));
    t.receive_window(VarInt::from_u32(64 * 1024 * 1024));
    t.send_window(64 * 1024 * 1024);
    t.datagram_send_buffer_size(crate::net::DATAGRAM_SEND_BUFFER);
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 证书的 SHA-256 指纹
pub(crate) fn fingerprint(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// 本端直连用的证书：优先用 LinkConfig 里的设备证书，否则临时生成自签名证书
pub(crate) struct Cert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    pub fingerprint: [u8; 32],
    /// 设备证书对应的设备 ID（临时证书为 `None`）
    pub device_id: Option<[u8; 16]>,
    /// 信任包里的 device CA（PEM）；有它才启用 v2 的证书链校验
    pub device_ca_pem: Option<String>,
}

impl Cert {
    pub fn generate() -> Result<Self> {
        let ck = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])
            .map_err(|e| anyhow!("can't generate a direct path certificate: {e}"))?;
        let der = ck.cert.der().clone();
        Ok(Self {
            fingerprint: fingerprint(&der),
            der,
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
            device_id: None,
            device_ca_pem: None,
        })
    }

    /// 按 [`crate::net::LinkConfig`] 构建设备证书（没有配置客户端证书时退回临时证书）
    pub fn from_link(cfg: &crate::net::LinkConfig) -> Result<Self> {
        match (&cfg.client_cert_pem, &cfg.client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let chain: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                        .collect::<Result<_, _>>()
                        .context("bad device certificate PEM")?;
                let der = chain
                    .first()
                    .cloned()
                    .ok_or_else(|| anyhow!("device certificate PEM is empty"))?;
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                    .context("bad device private key PEM")?;
                let device_id = (cfg.device_id != [0; 16])
                    .then_some(cfg.device_id)
                    .or_else(|| san_device_id(der.as_ref()));
                Ok(Self {
                    fingerprint: fingerprint(&der),
                    der,
                    key,
                    device_id,
                    device_ca_pem: cfg.device_ca_pem.clone(),
                })
            }
            _ => {
                let mut cert = Self::generate()?;
                cert.device_ca_pem = cfg.device_ca_pem.clone();
                Ok(cert)
            }
        }
    }
}

/// 从设备证书的 SAN URI `airhand://tenant/<uuid>/device/<uuid>` 解析 device_id
pub(crate) fn san_device_id(der: &[u8]) -> Option<[u8; 16]> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    for gn in &san.value.general_names {
        let x509_parser::extensions::GeneralName::URI(uri) = gn else {
            continue;
        };
        let Some(rest) = uri.strip_prefix("airhand://tenant/") else {
            continue;
        };
        let Some((tenant, device)) = rest.split_once("/device/") else {
            continue;
        };
        if let (Some(tenant), Some(device)) = (parse_uuid16(tenant), parse_uuid16(device)) {
            let _ = tenant;
            return Some(device);
        }
    }
    None
}

fn parse_uuid16(s: &str) -> Option<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(clean.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn pem_roots(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("bad device CA PEM")
}

/// 被控端：接受控制端连过来的直连。配置了 device CA 时按它校验客户端设备证书（mTLS）
pub(crate) fn server_config(cert: &Cert) -> Result<ServerConfig> {
    let provider = provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut tls = if let Some(ca_pem) = cert.device_ca_pem.as_deref().filter(|p| !p.trim().is_empty()) {
        let mut roots = rustls::RootCertStore::empty();
        for der in pem_roots(ca_pem)? {
            roots.add(der)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .context("can't build direct path client verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert.der.clone()], cert.key.clone_key())
            .context("bad direct path certificate")?
    } else {
        builder
            .with_client_cert_verifier(Arc::new(AnyClient(provider)))
            .with_single_cert(vec![cert.der.clone()], cert.key.clone_key())
            .context("bad direct path certificate")?
    };
    tls.alpn_protocols = vec![DIRECT_ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let mut cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    cfg.transport_config(Arc::new(transport()));
    Ok(cfg)
}

/// 控制端：用证书 `cert` 连被控端的直连。
/// 配置了 device CA 且知道目标设备 ID 时，校验证书链与 SAN 设备 ID；
/// 否则只认 `host`（DirectOffer 里的证书指纹）。
pub(crate) fn client_config(
    cert: &Cert,
    host: [u8; 32],
    expected_host_device: Option<[u8; 16]>,
) -> Result<ClientConfig> {
    let provider = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            provider,
            fingerprint: host,
            expected_host_device,
            device_ca_pem: cert.device_ca_pem.clone(),
        }))
        .with_client_auth_cert(vec![cert.der.clone()], cert.key.clone_key())
        .context("bad direct path certificate")?;
    tls.alpn_protocols = vec![DIRECT_ALPN.to_vec()];
    let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cfg.transport_config(Arc::new(transport()));
    Ok(cfg)
}

/// 直连另一头的证书指纹（握手完成之后才有）
pub(crate) fn peer_fingerprint(conn: &Connection) -> Option<[u8; 32]> {
    peer_cert(conn).map(|der| fingerprint(der.as_ref()))
}

/// 直连另一头的设备 ID（从设备证书 SAN 解析；临时证书为 `None`）
pub(crate) fn peer_device_id(conn: &Connection) -> Option<[u8; 16]> {
    peer_cert(conn).and_then(|der| san_device_id(der.as_ref()))
}

fn peer_cert(conn: &Connection) -> Option<CertificateDer<'static>> {
    let certs = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    certs.first().cloned()
}

fn tls13_signature(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    rustls::crypto::verify_tls13_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

/// 校验证书链到 device CA，并核对 SAN 里的设备 ID
fn verify_device_cert(
    provider: &CryptoProvider,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    ca_pem: &str,
    expected_device: Option<[u8; 16]>,
) -> Result<(), String> {
    let ca_ders = pem_roots(ca_pem).map_err(|e| e.to_string())?;
    let anchors: Vec<rustls::pki_types::TrustAnchor<'_>> = ca_ders
        .iter()
        .map(|c| webpki::anchor_from_trusted_cert(c).map_err(|e| format!("bad device CA: {e}")))
        .collect::<Result<_, _>>()?;
    let ee = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|e| format!("bad peer certificate: {e}"))?;
    let now = UnixTime::now();
    ee.verify_for_usage(
        provider.signature_verification_algorithms.all,
        &anchors,
        intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| format!("peer certificate isn't trusted by the device CA: {e}"))?;
    let got = san_device_id(end_entity.as_ref())
        .ok_or_else(|| "peer device certificate has no airhand device SAN".to_string())?;
    if let Some(expected) = expected_device
        && got != expected
    {
        return Err("peer device certificate is for another device".into());
    }
    Ok(())
}

/// 控制端校验服务器证书：有 device CA 时校验证书链 + SAN 设备 ID；否则只认指纹
#[derive(Debug)]
struct Pinned {
    provider: Arc<CryptoProvider>,
    fingerprint: [u8; 32],
    expected_host_device: Option<[u8; 16]>,
    device_ca_pem: Option<String>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let (Some(expected), Some(ca_pem)) = (
            self.expected_host_device,
            self.device_ca_pem.as_deref().filter(|p| !p.trim().is_empty()),
        ) {
            verify_device_cert(
                &self.provider,
                end_entity,
                intermediates,
                ca_pem,
                Some(expected),
            )
            .map_err(rustls::Error::General)?;
            return Ok(ServerCertVerified::assertion());
        }
        if fingerprint(end_entity) == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the direct peer isn't this session's host".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 isn't used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        tls13_signature(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 任何客户端证书都接受（仅在未配置 device CA 的开发/测试路径使用）
#[derive(Debug)]
struct AnyClient(Arc<CryptoProvider>);

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 isn't used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        tls13_signature(&self.0, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0
            .signature_verification_algorithms
            .supported_schemes()
    }
}
