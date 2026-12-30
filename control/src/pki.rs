//! 控制面 PKI 与令牌密钥：根 CA、device CA、service CA、服务器证书、设备证书、Ed25519 令牌。
//!
//! 私钥只存在于数据目录 `/data/pki`（或测试内存里），不写入数据库。

use std::path::Path;
use std::sync::Arc;

use airhand_proto::access::{GrantClaims, GrantTicket, PermitClaims, PermitToken};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, CertifiedIssuer,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    SanType, SerialNumber,
};
use rcgen::string::Ia5String;
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::FromDer;

use crate::ids::{b64url, b64url_decode, hex, now_ms, random_bytes, sha256};

const ROOT_CERT: &str = "root_ca.pem";
const ROOT_KEY: &str = "root_ca_key.pem";
const DEVICE_CA_CERT: &str = "device_ca.pem";
const DEVICE_CA_KEY: &str = "device_ca_key.pem";
const SERVICE_CA_CERT: &str = "service_ca.pem";
const SERVICE_CA_KEY: &str = "service_ca_key.pem";
const SERVER_CERT: &str = "server_cert.pem";
const SERVER_KEY: &str = "server_key.pem";
const TOKEN_KEY: &str = "token_ed25519.key";

/// 内部系统设备证书有效期：约 50 年（50 × 365 天 + 13 个闰日）。
pub const DEVICE_CERT_VALIDITY_DAYS: i64 = 50 * 365 + 13;
/// 根 CA 与中间 CA 有效期：约 100 年，确保长期设备证书始终有可用的签发链。
const ROOT_CA_VALIDITY_DAYS: i64 = 100 * 365 + 25;
const INTERMEDIATE_CA_VALIDITY_DAYS: i64 = 100 * 365 + 24;

#[derive(Debug, Clone)]
pub struct IssuedCert {
    pub cert_pem: String,
    pub fingerprint_sha256: String,
    pub serial: String,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub tenant_id: String,
    pub device_id: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

pub struct Pki {
    pub root_cert_pem: String,
    root_key_pem: String,
    pub device_ca_cert_pem: String,
    device_ca_key_pem: String,
    pub service_ca_cert_pem: String,
    service_ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    token_key_pkcs8: Vec<u8>,
    pub token_public_key: [u8; 32],
    pub token_kid: String,
    /// 签发设备/中继证书的 CA bundle（device CA 或 service CA 单张 PEM）
    pub ca_bundle_pem: String,
}

impl Pki {
    /// 从数据目录加载；缺失时生成并持久化（文件权限 600）。
    pub fn load_or_create(data_dir: &Path, cert_names: &[String]) -> Result<Arc<Self>> {
        let dir = data_dir.join("pki");
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("can't create {}", dir.display()))?;
        let all_exist = [
            ROOT_CERT,
            ROOT_KEY,
            DEVICE_CA_CERT,
            DEVICE_CA_KEY,
            SERVICE_CA_CERT,
            SERVICE_CA_KEY,
            SERVER_CERT,
            SERVER_KEY,
            TOKEN_KEY,
        ]
        .iter()
        .all(|f| dir.join(f).is_file());
        if all_exist {
            let read = |f: &str| {
                std::fs::read_to_string(dir.join(f))
                    .with_context(|| format!("can't read {}", dir.join(f).display()))
            };
            let pki = Self::from_material(
                read(ROOT_CERT)?,
                read(ROOT_KEY)?,
                read(DEVICE_CA_CERT)?,
                read(DEVICE_CA_KEY)?,
                read(SERVICE_CA_CERT)?,
                read(SERVICE_CA_KEY)?,
                read(SERVER_CERT)?,
                read(SERVER_KEY)?,
                std::fs::read(dir.join(TOKEN_KEY))?,
            )?;
            return Ok(Arc::new(pki));
        }
        let generated = Self::generate_material(cert_names)?;
        generated.persist(&dir)?;
        Ok(Arc::new(generated))
    }

    pub fn in_memory() -> Result<Arc<Self>> {
        Ok(Arc::new(Self::generate_material(&["localhost".to_string()])?))
    }

    #[allow(clippy::too_many_arguments)]
    fn from_material(
        root_cert_pem: String,
        root_key_pem: String,
        device_ca_cert_pem: String,
        device_ca_key_pem: String,
        service_ca_cert_pem: String,
        service_ca_key_pem: String,
        server_cert_pem: String,
        server_key_pem: String,
        token_key_pkcs8: Vec<u8>,
    ) -> Result<Self> {
        let key = Ed25519KeyPair::from_pkcs8(&token_key_pkcs8)
            .map_err(|_| anyhow!("invalid Ed25519 token key"))?;
        let token_public_key: [u8; 32] = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow!("bad Ed25519 public key length"))?;
        let token_kid = token_kid_for(&token_public_key);
        Ok(Self {
            root_cert_pem,
            root_key_pem,
            device_ca_cert_pem: device_ca_cert_pem.clone(),
            device_ca_key_pem,
            service_ca_cert_pem: service_ca_cert_pem.clone(),
            service_ca_key_pem,
            server_cert_pem,
            server_key_pem,
            token_key_pkcs8,
            token_public_key,
            token_kid,
            ca_bundle_pem: format!("{device_ca_cert_pem}{service_ca_cert_pem}"),
        })
    }

    fn generate_material(cert_names: &[String]) -> Result<Self> {
        let rng = SystemRandom::new();
        let now = time::OffsetDateTime::now_utc();

        // 根 CA
        let mut root_params = CertificateParams::default();
        root_params.distinguished_name = DistinguishedName::new();
        root_params
            .distinguished_name
            .push(DnType::CommonName, "Airhand Control Root CA");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        root_params.not_before = now - time::Duration::hours(1);
        root_params.not_after = now + time::Duration::days(ROOT_CA_VALIDITY_DAYS);
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let root_cert = root_params.self_signed(&root_key)?;
        let root_cert_pem = root_cert.pem();
        let root_key_pem = root_key.serialize_pem();
        let root_issuer = Issuer::from_ca_cert_pem(&root_cert_pem, root_key)
            .context("reloading root CA issuer")?;

        // 中间 CA
        let mut device_params = CertificateParams::default();
        device_params.distinguished_name = DistinguishedName::new();
        device_params
            .distinguished_name
            .push(DnType::CommonName, "Airhand Device CA");
        device_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        device_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        device_params.not_before = now - time::Duration::hours(1);
        device_params.not_after = now + time::Duration::days(INTERMEDIATE_CA_VALIDITY_DAYS);
        let device_ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let device_ca =
            CertifiedIssuer::signed_by(device_params, device_ca_key, &root_issuer)?;
        let device_ca_cert_pem = device_ca.pem();
        let device_ca_key_pem = device_ca.key().serialize_pem();

        let mut service_params = CertificateParams::default();
        service_params.distinguished_name = DistinguishedName::new();
        service_params
            .distinguished_name
            .push(DnType::CommonName, "Airhand Service CA");
        service_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        service_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        service_params.not_before = now - time::Duration::hours(1);
        service_params.not_after = now + time::Duration::days(INTERMEDIATE_CA_VALIDITY_DAYS);
        let service_ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let service_ca =
            CertifiedIssuer::signed_by(service_params, service_ca_key, &root_issuer)?;
        let service_ca_cert_pem = service_ca.pem();
        let service_ca_key_pem = service_ca.key().serialize_pem();

        // 控制面 HTTPS 服务器证书（service CA 签发；SAN 默认 localhost，生产通过 AIRHAND_CONTROL_CERT_NAMES 配置）
        let service_issuer = Issuer::from_ca_cert_pem(
            &service_ca_cert_pem,
            KeyPair::from_pem(&service_ca_key_pem)?,
        )?;
        let server_params = server_cert_params(cert_names, now)?;
        let server_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let server_cert = server_params.signed_by(&server_key, &service_issuer)?;
        let server_cert_pem = server_cert.pem();
        let server_key_pem = server_key.serialize_pem();

        // Ed25519 令牌签名密钥
        let token_key_doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("can't generate Ed25519 key"))?;
        let token_key_pkcs8 = token_key_doc.as_ref().to_vec();

        Self::from_material(
            root_cert_pem,
            root_key_pem,
            device_ca_cert_pem,
            device_ca_key_pem,
            service_ca_cert_pem,
            service_ca_key_pem,
            server_cert_pem,
            server_key_pem,
            token_key_pkcs8,
        )
    }

    fn persist(&self, dir: &Path) -> Result<()> {
        let write = |f: &str, content: &[u8]| -> Result<()> {
            let path = dir.join(f);
            std::fs::write(&path, content)
                .with_context(|| format!("can't write {}", path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            Ok(())
        };
        write(ROOT_CERT, self.root_cert_pem.as_bytes())?;
        write(ROOT_KEY, self.root_key_pem.as_bytes())?;
        write(DEVICE_CA_CERT, self.device_ca_cert_pem.as_bytes())?;
        write(DEVICE_CA_KEY, self.device_ca_key_pem.as_bytes())?;
        write(SERVICE_CA_CERT, self.service_ca_cert_pem.as_bytes())?;
        write(SERVICE_CA_KEY, self.service_ca_key_pem.as_bytes())?;
        write(SERVER_CERT, self.server_cert_pem.as_bytes())?;
        write(SERVER_KEY, self.server_key_pem.as_bytes())?;
        write(TOKEN_KEY, &self.token_key_pkcs8)?;
        Ok(())
    }

    /// 签发设备 mTLS 客户端证书（device CA）。内部系统证书有效期固定约 50 年。
    pub fn issue_device_cert(
        &self,
        csr_pem: &str,
        tenant_id: &str,
        device_id: &str,
    ) -> Result<IssuedCert> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| anyhow!("invalid CSR: {e}"))?;
        let now = time::OffsetDateTime::now_utc();
        let not_before = now - time::Duration::minutes(5);
        let not_after = now + time::Duration::days(DEVICE_CERT_VALIDITY_DAYS);
        let serial_bytes: [u8; 16] = random_bytes();
        let serial = hex(&serial_bytes);

        csr.params.is_ca = IsCa::NoCa;
        csr.params.not_before = not_before;
        csr.params.not_after = not_after;
        csr.params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr.params.distinguished_name = DistinguishedName::new();
        csr.params
            .distinguished_name
            .push(DnType::CommonName, format!("airhand-device-{device_id}"));
        let uri = format!("airhand://tenant/{tenant_id}/device/{device_id}");
        csr.params.subject_alt_names =
            vec![SanType::URI(Ia5String::try_from(uri.as_str())?)];

        let key = KeyPair::from_pem(&self.device_ca_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.device_ca_cert_pem, key)?;
        let cert = csr.params.signed_by(&csr.public_key, &issuer)?;
        let cert_pem = cert.pem();
        let fingerprint_sha256 = hex(&sha256(cert.der()));
        Ok(IssuedCert {
            cert_pem,
            fingerprint_sha256,
            serial,
            not_before_ms: (not_before.unix_timestamp()) * 1000,
            not_after_ms: (not_after.unix_timestamp()) * 1000,
        })
    }

    /// 签发中继节点内部 mTLS 证书（service CA）。
    pub fn issue_relay_cert(&self, relay_id: &str) -> Result<(String, String)> {
        let now = time::OffsetDateTime::now_utc();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("airhand-relay-{relay_id}"));
        params.is_ca = IsCa::NoCa;
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(30);
        params.serial_number = Some(SerialNumber::from_slice(&random_bytes::<16>()));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(format!(
            "airhand://relay/{relay_id}"
        )
        .as_str())?)];
        let service_key = KeyPair::from_pem(&self.service_ca_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.service_ca_cert_pem, service_key)?;
        let cert = params.signed_by(&key, &issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// 生成控制面 HTTPS 服务器证书（写入数据目录时使用）。返回 (cert_pem, key_pem)。
    pub fn issue_server_cert(&self, names: &[String]) -> Result<(String, String)> {
        let now = time::OffsetDateTime::now_utc();
        let params = server_cert_params(names, now)?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let service_key = KeyPair::from_pem(&self.service_ca_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.service_ca_cert_pem, service_key)?;
        let cert = params.signed_by(&key, &issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    // ───────────── Ed25519 签名 ─────────────

    fn token_key(&self) -> Result<Ed25519KeyPair> {
        Ed25519KeyPair::from_pkcs8(&self.token_key_pkcs8)
            .map_err(|_| anyhow!("invalid Ed25519 token key"))
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
        let key = self.token_key()?;
        let sig = key.sign(msg);
        sig.as_ref()
            .try_into()
            .map_err(|_| anyhow!("bad Ed25519 signature length"))
    }

    pub fn verify_sig(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        UnparsedPublicKey::new(&ED25519, &self.token_public_key)
            .verify(msg, sig)
            .map_err(|_| anyhow!("invalid signature"))
    }

    pub fn sign_grant(&self, mut claims: GrantClaims) -> Result<GrantTicket> {
        claims.version = 1;
        claims.issuer_kid = self.token_kid.clone();
        if !airhand_proto::access::validate_scope_bits(claims.scopes) {
            bail!("invalid scope bits");
        }
        let bytes = minicbor::to_vec(&claims)?;
        let signature = self.sign(&bytes)?;
        Ok(GrantTicket::from_claims(claims, signature))
    }

    pub fn verify_grant(&self, ticket: &GrantTicket) -> Result<GrantClaims> {
        if ticket.version != 1 {
            bail!("unsupported grant version");
        }
        if ticket.issuer_kid != self.token_kid {
            bail!("unknown issuer kid");
        }
        if !airhand_proto::access::validate_scope_bits(ticket.scopes) {
            bail!("invalid scope bits");
        }
        self.verify_sig(&ticket.signing_bytes(), &ticket.signature)?;
        Ok(ticket.claims())
    }

    pub fn sign_permit(&self, mut claims: PermitClaims) -> Result<PermitToken> {
        claims.version = 1;
        claims.issuer_kid = self.token_kid.clone();
        let bytes = minicbor::to_vec(&claims)?;
        let signature = self.sign(&bytes)?;
        Ok(PermitToken::from_claims(claims, signature))
    }

    pub fn verify_permit(&self, token: &PermitToken) -> Result<PermitClaims> {
        if token.version != 1 || token.issuer_kid != self.token_kid {
            bail!("unsupported or unknown permit");
        }
        self.verify_sig(&token.signing_bytes(), &token.signature)?;
        Ok(token.claims())
    }

    // ───────────── 用户 JWT（EdDSA） ─────────────

    pub fn sign_jwt(&self, claims: &UserTokenClaims) -> Result<String> {
        let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": self.token_kid });
        let signing_input = format!(
            "{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(&serde_json::to_vec(claims)?)
        );
        let sig = self.sign(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", b64url(&sig)))
    }

    pub fn verify_jwt(&self, token: &str, now_ms: i64) -> Result<UserTokenClaims> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            bail!("malformed token");
        }
        let header_raw = b64url_decode(parts[0]).ok_or_else(|| anyhow!("bad header encoding"))?;
        let header: serde_json::Value = serde_json::from_slice(&header_raw)?;
        if header.get("alg").and_then(|v| v.as_str()) != Some("EdDSA") {
            bail!("unsupported token alg");
        }
        if header.get("kid").and_then(|v| v.as_str()) != Some(self.token_kid.as_str()) {
            bail!("unknown token kid");
        }
        let sig = b64url_decode(parts[2]).ok_or_else(|| anyhow!("bad signature encoding"))?;
        self.verify_sig(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)?;
        let payload = b64url_decode(parts[1]).ok_or_else(|| anyhow!("bad payload encoding"))?;
        let claims: UserTokenClaims = serde_json::from_slice(&payload)?;
        if claims.exp * 1000 <= now_ms {
            bail!("token expired");
        }
        if claims.iss != "airhand-control" || claims.aud != "airhand-relay" {
            bail!("invalid token audience");
        }
        Ok(claims)
    }

    // ───────────── TLS ─────────────

    /// 公开 HTTPS 监听：浏览器/管理 API 可以不提供客户端证书；设备 API（`/api/v1/device/*`）
    /// 在路由层要求提供 device CA 签发的设备证书（这里请求并校验，但不强制每一条连接都有）。
    pub fn public_tls(&self) -> Result<TlsAcceptor> {
        build_tls(self, Some((&self.device_ca_cert_pem, false)))
    }

    /// 内部监听：mTLS，客户端必须持有 service CA 签发的证书（中继节点）。
    pub fn internal_tls(&self) -> Result<TlsAcceptor> {
        build_tls(self, Some((&self.service_ca_cert_pem, true)))
    }
}

fn token_kid_for(pubkey: &[u8; 32]) -> String {
    let digest = Sha256::digest(pubkey);
    format!("ed25519-{}", hex(&digest[..6]))
}

fn server_cert_params(
    names: &[String],
    now: time::OffsetDateTime,
) -> Result<CertificateParams> {
    let names: Vec<String> = if names.is_empty() {
        vec!["localhost".into()]
    } else {
        names.to_vec()
    };
    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "airhand-control");
    params.is_ca = IsCa::NoCa;
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(395);
    params.serial_number = Some(SerialNumber::from_slice(&random_bytes::<16>()));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    Ok(params)
}

/// `client_auth`：`Some((签发客户端证书的 CA PEM, 是否强制要求客户端证书))`；`None` 不请求客户端证书。
#[allow(deprecated)]
fn build_tls(pki: &Pki, client_auth: Option<(&str, bool)>) -> Result<TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(pki.server_cert_pem.as_bytes())
            .collect::<Result<_, _>>()?;
    // 服务器证书由 service CA 签发，而 service CA 又由 root CA 签发：TLS 握手需带上中间证书，
    // 否则只信任 root CA（或只拿到服务端叶子证书）的客户端无法完成证书链校验。
    chain.extend(
        CertificateDer::pem_slice_iter(pki.service_ca_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()?,
    );
    let key = PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes())?;
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut config = if let Some((ca_pem, required)) = client_auth {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert?)?;
        }
        let verifier_builder = WebPkiClientVerifier::builder(Arc::new(roots));
        let verifier = if required {
            verifier_builder.build()?
        } else {
            // 公开监听：浏览器可以不提供客户端证书；设备 API 在路由层检查证书不存在则拒绝
            verifier_builder.allow_unauthenticated().build()?
        };
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)?
    } else {
        builder.with_no_client_auth().with_single_cert(chain, key)?
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// 从 CSR 提取 SPKI DER 并验证 CSR 自签名。
pub fn csr_spki_der(csr_pem: &str) -> Result<Vec<u8>> {
    let der = pem_to_der(csr_pem, "CERTIFICATE REQUEST")?;
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(&der)
        .map_err(|e| anyhow!("invalid CSR: {e}"))?;
    csr.verify_signature()
        .map_err(|e| anyhow!("invalid CSR signature: {e}"))?;
    Ok(csr.certification_request_info.subject_pki.raw.to_vec())
}

/// 验证 P-256 SPKI 公钥对消息的 ECDSA(SHA-256, DER) 签名。
pub fn verify_p256_spki(spki_der: &[u8], msg: &[u8], sig_der: &[u8]) -> Result<()> {
    let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der)
        .map_err(|e| anyhow!("invalid SPKI: {e}"))?;
    UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_ASN1,
        spki.subject_public_key.data.as_ref(),
    )
    .verify(msg, sig_der)
    .map_err(|_| anyhow!("signature verification failed"))
}

pub fn pem_to_der(pem: &str, label: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| anyhow!("missing {begin}"))?
        + begin.len();
    let stop = pem[start..]
        .find(&end)
        .ok_or_else(|| anyhow!("missing {end}"))?
        + start;
    let body: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .context("invalid PEM base64")
}

pub fn cert_fingerprint_sha256(cert_pem: &str) -> Result<String> {
    let der = pem_to_der(cert_pem, "CERTIFICATE")?;
    Ok(hex(&sha256(&der)))
}

pub fn user_token_claims(
    user_id: &str,
    tenant_id: &str,
    device_id: &str,
    ttl_secs: i64,
) -> UserTokenClaims {
    let now = now_ms() / 1000;
    UserTokenClaims {
        iss: "airhand-control".into(),
        aud: "airhand-relay".into(),
        sub: user_id.to_string(),
        tenant_id: tenant_id.to_string(),
        device_id: device_id.to_string(),
        iat: now,
        exp: now + ttl_secs,
        jti: hex(&random_bytes::<16>()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::SigningKey as _;

    #[test]
    fn device_cert_issuance_and_verification() {
        let pki = Pki::in_memory().unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let csr = params.serialize_request(&key).unwrap();
        let csr_pem = csr.pem().unwrap();
        let spki = csr_spki_der(&csr_pem).unwrap();

        let tenant = "018f0000-0000-7000-8000-000000000001";
        let device = "018f0000-0000-7000-8000-000000000002";
        let issued = pki.issue_device_cert(&csr_pem, tenant, device).unwrap();
        assert_eq!(issued.fingerprint_sha256.len(), 64);
        let der = pem_to_der(&issued.cert_pem, "CERTIFICATE").unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let uri = format!("airhand://tenant/{tenant}/device/{device}");
        let san = cert
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .any(|n| n.to_string().contains(&uri));
        assert!(san, "missing device URI SAN");
        let eku = cert.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.client_auth);
        let validity = cert.validity();
        let days = (validity.not_after.timestamp() - validity.not_before.timestamp()) / 86_400;
        assert!(
            days >= DEVICE_CERT_VALIDITY_DAYS,
            "device certificate should be valid for about 50 years, got {days} days"
        );
        // CA 有效期必须长于设备证书
        let parse_days = |pem: &str| {
            let der = pem_to_der(pem, "CERTIFICATE").unwrap();
            let (_, ca) = x509_parser::parse_x509_certificate(&der).unwrap();
            (ca.validity().not_after.timestamp() - ca.validity().not_before.timestamp()) / 86_400
        };
        assert!(parse_days(&pki.root_cert_pem) >= ROOT_CA_VALIDITY_DAYS);
        assert!(parse_days(&pki.device_ca_cert_pem) >= INTERMEDIATE_CA_VALIDITY_DAYS);
        assert!(parse_days(&pki.device_ca_cert_pem) > days);
        // 验证 SPKI 签名（用 CSR 私钥签一条消息再验）
        let msg = b"hello-airhand";
        let sig_der = key.sign(msg).unwrap();
        verify_p256_spki(&spki, msg, &sig_der).unwrap();
        assert!(verify_p256_spki(&spki, b"other", &sig_der).is_err());
    }

    #[test]
    fn grant_permit_and_jwt_signatures() {
        let pki = Pki::in_memory().unwrap();
        let claims = GrantClaims {
            version: 1,
            grant_id: [1; 16],
            tenant_id: [2; 16],
            session_id: 42,
            controller_device_id: [3; 16],
            controller_user_id: [4; 16],
            target_device_id: [5; 16],
            scopes: 3,
            flags: 0,
            issued_at_ms: 1000,
            connect_deadline_ms: 2000,
            expires_at_ms: 3000,
            issuer_kid: String::new(),
        };
        let ticket = pki.sign_grant(claims.clone()).unwrap();
        assert_eq!(pki.verify_grant(&ticket).unwrap(), ticket.claims());
        let mut bad = ticket.clone();
        bad.scopes = 1;
        assert!(pki.verify_grant(&bad).is_err());

        let permit = pki
            .sign_permit(PermitClaims {
                version: 1,
                permit_id: [9; 16],
                tenant_id: [2; 16],
                session_id: 42,
                target_device_id: [5; 16],
                tool: "airhand_exec".into(),
                scope: 17,
                args_digest: [7; 32],
                issued_at_ms: 1,
                expires_at_ms: 2,
                issuer_kid: String::new(),
            })
            .unwrap();
        assert_eq!(pki.verify_permit(&permit).unwrap().tool, "airhand_exec");

        let now = now_ms();
        let claims = user_token_claims("u1", "018f-t", "018f-d", 900);
        let jwt = pki.sign_jwt(&claims).unwrap();
        assert_eq!(pki.verify_jwt(&jwt, now).unwrap(), claims);
        assert!(pki.verify_jwt(&jwt, now + 901_000).is_err());
        let tampered = format!("{}x", &jwt[..jwt.len() - 1]);
        assert!(pki.verify_jwt(&tampered, now).is_err());
    }

    #[test]
    fn tls_configs_build() {
        let pki = Pki::in_memory().unwrap();
        pki.public_tls().unwrap();
        pki.internal_tls().unwrap();
    }

    fn test_client_config(pki: &Pki, client: Option<(&str, &str)>) -> rustls::ClientConfig {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pki.root_cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
        match client {
            Some((cert_pem, key_pem)) => {
                let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
                builder.with_client_auth_cert(chain, key).unwrap()
            }
            None => builder.with_no_client_auth(),
        }
    }

    async fn test_handshake(
        acceptor: TlsAcceptor,
        client: Arc<rustls::ClientConfig>,
    ) -> Result<Option<Vec<u8>>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let stream = acceptor.accept(tcp).await?;
            Ok::<_, anyhow::Error>(
                stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first().map(|c| c.as_ref().to_vec())),
            )
        });
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let domain = rustls::pki_types::ServerName::try_from("localhost")?;
        let client_res = tokio_rustls::TlsConnector::from(client)
            .connect(domain, tcp)
            .await;
        let server_res = server.await?;
        match (client_res, server_res) {
            (Ok(_), Ok(peer)) => Ok(peer),
            (Err(e), _) => Err(e.into()),
            (Ok(_), Err(e)) => Err(e),
        }
    }

    #[tokio::test]
    async fn public_tls_requests_device_cert_but_allows_browsers_without_one() {
        let pki = Pki::in_memory().unwrap();
        let acceptor = pki.public_tls().unwrap();

        // 浏览器/管理 API：没有客户端证书也能握手
        let peer = test_handshake(
            acceptor.clone(),
            Arc::new(test_client_config(&pki, None)),
        )
        .await
        .unwrap();
        assert!(peer.is_none());

        // 有效设备证书：握手通过并把叶子证书交给路由层
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let csr_pem = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let issued = pki
            .issue_device_cert(
                &csr_pem,
                "018f0000-0000-7000-8000-000000000001",
                "018f0000-0000-7000-8000-000000000002",
            )
            .unwrap();
        let key_pem = key.serialize_pem();
        let peer = test_handshake(
            acceptor.clone(),
            Arc::new(test_client_config(&pki, Some((&issued.cert_pem, &key_pem)))),
        )
        .await
        .unwrap();
        assert_eq!(peer, Some(pem_to_der(&issued.cert_pem, "CERTIFICATE").unwrap()));

        // 别的 device CA 签发的证书：TLS 层拒绝
        let other = Pki::in_memory().unwrap();
        let issued_other = other
            .issue_device_cert(
                &csr_pem,
                "018f0000-0000-7000-8000-000000000001",
                "018f0000-0000-7000-8000-000000000003",
            )
            .unwrap();
        let rejected = test_handshake(
            acceptor,
            Arc::new(test_client_config(
                &pki,
                Some((&issued_other.cert_pem, &key_pem)),
            )),
        )
        .await;
        assert!(rejected.is_err());
    }

    #[test]
    fn pki_persists_and_reloads_unchanged() {
        let dir = std::env::temp_dir().join(format!(
            "airhand-pki-test-{}",
            hex(&random_bytes::<8>())
        ));
        let names = vec!["localhost".to_string()];
        let first = Pki::load_or_create(&dir, &names).unwrap();
        assert!(
            dir.join("pki").join("root_ca_key.pem").is_file(),
            "root CA key must be persisted so reloads reuse the same PKI"
        );
        let second = Pki::load_or_create(&dir, &names).unwrap();
        assert_eq!(first.root_cert_pem, second.root_cert_pem);
        assert_eq!(first.root_key_pem, second.root_key_pem);
        assert_eq!(first.device_ca_cert_pem, second.device_ca_cert_pem);
        assert_eq!(first.service_ca_cert_pem, second.service_ca_cert_pem);
        assert_eq!(first.server_cert_pem, second.server_cert_pem);
        assert_eq!(first.server_key_pem, second.server_key_pem);
        assert_eq!(first.token_public_key, second.token_public_key);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
