//! 控制面 HTTP 客户端（web v11 用）：基于 hyper + tokio-rustls 的最小 JSON 客户端。
//! 只连接 `device.json` 里配置的 controlUrl，并用 `control-ca.pem` 校验证书。

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming};
use hyper::client::conn::http1;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Clone)]
pub struct ControlHttp {
    base: String,
    scheme: String,
    host: String,
    port: u16,
    tls: Option<Arc<ClientConfig>>,
}

impl ControlHttp {
    /// `base`：`https://airhand-control-v11:38443`（无尾斜杠）；`ca_pem`：控制面根 CA。
    /// 没有客户端证书（注册流程用）。
    pub fn new(base: &str, ca_pem: &str) -> Result<Self> {
        Self::build(base, ca_pem, None)
    }

    /// 带设备 mTLS 客户端证书的控制面客户端（设备 API 用）。
    pub fn with_client_cert(
        base: &str,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<Self> {
        Self::build(base, ca_pem, Some((cert_pem, key_pem)))
    }

    fn build(base: &str, ca_pem: &str, client: Option<(&str, &str)>) -> Result<Self> {
        let base = base.trim_end_matches('/').to_string();
        let (scheme, rest) = base
            .split_once("://")
            .ok_or_else(|| anyhow!("controlUrl must start with http(s)://"))?;
        if scheme != "http" && scheme != "https" {
            bail!("unsupported controlUrl scheme: {scheme}");
        }
        let (host, port) = match rest.split_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().context("invalid controlUrl port")?),
            None => (
                rest.to_string(),
                if scheme == "https" { 443 } else { 80 },
            ),
        };
        if host.is_empty() {
            bail!("controlUrl has no host");
        }
        let tls = if scheme == "https" {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
                let cert = cert.context("invalid control CA PEM")?;
                roots.add(cert).context("adding control CA")?;
            }
            if roots.is_empty() {
                bail!("control CA PEM has no certificate");
            }
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let builder = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots);
            let cfg = if let Some((cert_pem, key_pem)) = client {
                let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .context("invalid device certificate PEM")?;
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                    .context("invalid device private key PEM")?;
                builder
                    .with_client_auth_cert(certs, key)
                    .context("invalid device client certificate")?
            } else {
                builder.with_no_client_auth()
            };
            Some(Arc::new(cfg))
        } else {
            None
        };
        Ok(Self {
            base: base.clone(),
            scheme: scheme.to_string(),
            host,
            port,
            tls,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// 发 JSON 请求；返回 (HTTP 状态码, 解析后的 JSON（非 JSON 时为 Null）)。
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let method: Method = method.parse().context("invalid HTTP method")?;
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let addr = (self.host.as_str(), self.port);
        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("can't connect to control plane {}:{}", self.host, self.port))?;
        let _ = tcp.set_nodelay(true);
        if self.scheme == "https" {
            let cfg = self.tls.clone().context("missing TLS config")?;
            let domain = ServerName::try_from(self.host.clone()).context("invalid control hostname")?;
            let tls = TlsConnector::from(cfg)
                .connect(domain, tcp)
                .await
                .context("control plane TLS handshake failed")?;
            self.exchange(TokioIo::new(tls), method, path, headers, payload).await
        } else {
            self.exchange(TokioIo::new(tcp), method, path, headers, payload).await
        }
    }

    /// 流式请求：返回状态码、Content-Type 和未读完的响应体（用于 SSE 透传）。
    pub async fn request_stream(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<(u16, String, Incoming)> {
        let method: Method = method.parse().context("invalid HTTP method")?;
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let addr = (self.host.as_str(), self.port);
        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("can't connect to control plane {}:{}", self.host, self.port))?;
        let _ = tcp.set_nodelay(true);
        let (status, content_type, body) = if self.scheme == "https" {
            let cfg = self.tls.clone().context("missing TLS config")?;
            let domain = ServerName::try_from(self.host.clone()).context("invalid control hostname")?;
            let tls = TlsConnector::from(cfg)
                .connect(domain, tcp)
                .await
                .context("control plane TLS handshake failed")?;
            self.exchange_stream(TokioIo::new(tls), method, path, headers, payload).await?
        } else {
            self.exchange_stream(TokioIo::new(tcp), method, path, headers, payload).await?
        };
        Ok((status, content_type, body))
    }

    async fn exchange_stream<I>(
        &self,
        io: I,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        payload: String,
    ) -> Result<(u16, String, Incoming)>
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(io).await.context("HTTP handshake failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("{}:{}", self.host, self.port))
            .header("accept", "text/event-stream, application/json");
        let has_content_type = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        if !payload.is_empty() && !has_content_type {
            builder = builder.header("content-type", "application/json");
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let req = builder
            .body(BytesBody(Some(Bytes::from(payload))))
            .context("building control request")?;
        let resp = sender.send_request(req).await.context("control request failed")?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        Ok((status, content_type, resp.into_body()))
    }

    async fn exchange<I>(
        &self,
        io: I,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        payload: String,
    ) -> Result<(u16, Value)>
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(io).await.context("HTTP handshake failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("{}:{}", self.host, self.port))
            .header("accept", "application/json");
        let has_content_type = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        if !payload.is_empty() && !has_content_type {
            builder = builder.header("content-type", "application/json");
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let req = builder
            .body(BytesBody(Some(Bytes::from(payload))))
            .context("building control request")?;
        let resp = sender.send_request(req).await.context("control request failed")?;
        let status = resp.status().as_u16();
        let mut body = resp.into_body();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let frame = frame.context("reading control response")?;
            if let Ok(data) = frame.into_data() {
                buf.extend_from_slice(&data);
            }
        }
        let value = if buf.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&buf).unwrap_or(Value::Null)
        };
        Ok((status, value))
    }
}

/// 极简请求体（避免额外引入 http-body-util）：一次性 Bytes。
struct BytesBody(Option<Bytes>);

impl Body for BytesBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.0.take().filter(|b| !b.is_empty()).map(|b| Ok(Frame::data(b))))
    }
}

/// 供 enroll / 测试使用：从 PEM 取 base64（去掉首尾行与空白）。
pub fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("")
}

#[allow(dead_code)]
fn _incoming_marker(_: Incoming) {}
