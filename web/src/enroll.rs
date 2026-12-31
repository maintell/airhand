//! `airhand-web enroll`：把网页控制台以 `device_class=web` 注册到控制面，轮询管理员批准后保存设备证书/私钥与 `device.json`。
//!
//! 用法：
//! `airhand-web enroll --control-url https://airhand-control-v11:38443 --ca /path/control-ca.pem --data /data --name web-console-shanghai`

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, SigningKey as _};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::json;

use crate::control::{ControlHttp, pem_body};

struct Opts {
    control_url: String,
    ca: PathBuf,
    data: PathBuf,
    name: String,
    token: Option<String>,
    identity: String,
    remark: String,
}

fn parse_args(args: &[String]) -> Result<Opts> {
    let mut control_url = None;
    let mut ca = None;
    let mut data = PathBuf::from("/data");
    let mut name = format!("airhand-web-{}", hostname());
    let mut token = None;
    let mut identity = String::new();
    let mut remark = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--control-url" => {
                control_url = args.get(i + 1).cloned();
                i += 2;
            }
            "--ca" => {
                ca = args.get(i + 1).map(PathBuf::from);
                i += 2;
            }
            "--data" => {
                data = PathBuf::from(args.get(i + 1).context("missing value for --data")?);
                i += 2;
            }
            "--name" => {
                name = args.get(i + 1).cloned().context("missing value for --name")?;
                i += 2;
            }
            "--token" => {
                token = args.get(i + 1).cloned();
                i += 2;
            }
            "--token-file" => {
                let path = PathBuf::from(args.get(i + 1).context("missing value for --token-file")?);
                token = Some(std::fs::read_to_string(&path)
                    .with_context(|| format!("can't read token file {}", path.display()))?
                    .trim()
                    .to_string());
                i += 2;
            }
            "--identity" => {
                identity = args.get(i + 1).cloned().unwrap_or_default();
                i += 2;
            }
            "--remark" => {
                remark = args.get(i + 1).cloned().unwrap_or_default();
                i += 2;
            }
            other => bail!("unknown enroll option: {other}"),
        }
    }
    Ok(Opts {
        control_url: control_url.ok_or_else(|| anyhow::anyhow!("--control-url is required"))?,
        ca: ca.ok_or_else(|| anyhow::anyhow!("--ca <control-ca.pem> is required"))?,
        data,
        name,
        token: token.filter(|s| !s.trim().is_empty()),
        identity,
        remark,
    })
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "airhand-web".into())
}

/// 本机网卡 MAC（Linux 容器/主机读取 /sys/class/net）；控制面用于按硬件复用设备与 6 位 ID。
pub(crate) fn host_macs() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut out: Vec<String> = Vec::new();
        let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
            return out;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "lo" {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(format!("/sys/class/net/{name}/address")) else {
                continue;
            };
            let hex: String = raw
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_uppercase())
                .collect();
            if hex.len() != 12 || hex.chars().all(|c| c == '0') || hex.chars().all(|c| c == 'F') {
                continue;
            }
            let pairs: Vec<String> = (0..12).step_by(2).map(|i| hex[i..i + 2].to_string()).collect();
            let mac = pairs.join(":");
            if !out.contains(&mac) {
                out.push(mac);
            }
        }
        out.sort();
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

pub async fn run(args: &[String]) -> Result<()> {
    let opts = parse_args(args)?;
    let ca_pem = std::fs::read_to_string(&opts.ca)
        .with_context(|| format!("can't read control CA {}", opts.ca.display()))?;
    enroll_with(
        &opts.control_url,
        &ca_pem,
        &opts.data,
        &opts.name,
        opts.token.as_deref(),
        &opts.identity,
        &opts.remark,
    )
    .await
}

/// 容器/服务部署时从环境变量自动以 GuestUser 接入并保存 device.json（无设备身份时）：
/// `AIRHAND_CONTROL_URL`、`AIRHAND_CONTROL_CA`（PEM 文件路径或 PEM 文本）、可选
/// `AIRHAND_TENANT_TOKEN`、`AIRHAND_IDENTITY`、`AIRHAND_REMARK`、`AIRHAND_NAME`。
pub async fn ensure_from_env(data_dir: &Path) -> Result<bool> {
    if data_dir.join("device.json").is_file() {
        return Ok(false);
    }
    let Some(url) = std::env::var("AIRHAND_CONTROL_URL").ok().filter(|v| !v.trim().is_empty()) else {
        return Ok(false);
    };
    let Some(ca_raw) = std::env::var("AIRHAND_CONTROL_CA").ok().filter(|v| !v.trim().is_empty()) else {
        bail!("AIRHAND_CONTROL_URL is set but AIRHAND_CONTROL_CA is missing");
    };
    let ca_pem = if ca_raw.contains("BEGIN CERTIFICATE") {
        ca_raw
    } else {
        std::fs::read_to_string(&ca_raw)
            .with_context(|| format!("can't read AIRHAND_CONTROL_CA file {ca_raw}"))?
    };
    let name = std::env::var("AIRHAND_NAME").unwrap_or_else(|_| format!("airhand-web-{}", hostname()));
    let token = std::env::var("AIRHAND_TENANT_TOKEN").ok().filter(|s| !s.trim().is_empty());
    let identity = std::env::var("AIRHAND_IDENTITY").unwrap_or_default();
    let remark = std::env::var("AIRHAND_REMARK").unwrap_or_default();
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("can't create {}", data_dir.display()))?;
    enroll_with(&url, &ca_pem, data_dir, &name, token.as_deref(), &identity, &remark).await?;
    Ok(true)
}

async fn enroll_with(
    control_url: &str,
    ca_pem: &str,
    data: &Path,
    name: &str,
    token: Option<&str>,
    identity: &str,
    remark: &str,
) -> Result<()> {
    let http = ControlHttp::new(control_url, ca_pem)?;

    // 1. 本地密钥与 CSR（P-256） + 审计公钥（Ed25519）
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let key_pem = key.serialize_pem();
    let spki_der = B64
        .decode(pem_body(&key.public_key_pem()))
        .context("decoding public key PEM")?;
    let params = CertificateParams::new(Vec::<String>::new())?;
    let csr_pem = params.serialize_request(&key)?.pem()?;
    let audit_doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("can't generate Ed25519 audit key"))?;
    let audit_pkcs8 = audit_doc.as_ref().to_vec();
    let audit_pub = Ed25519KeyPair::from_pkcs8(&audit_pkcs8)
        .map_err(|_| anyhow::anyhow!("invalid Ed25519 audit key"))?
        .public_key()
        .as_ref()
        .to_vec();

    let hostname = hostname();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let base_body = json!({
        "publicKeySpki": B64.encode(&spki_der),
        "auditPublicKey": B64.encode(&audit_pub),
        "deviceClass": "web",
        "hostname": hostname,
        "os": os,
        "osVersion": "",
        "windowsBuild": "",
        "arch": arch,
        "network": [],
        "macs": host_macs(),
        "clientVersion": env!("CARGO_PKG_VERSION"),
        "displayName": name,
        "autoApprove": true,
        "identity": identity.trim(),
        "remark": remark.trim(),
    });

    // 2. 挑战
    let (status, challenge) = http
        .request("POST", "/api/v1/enrollments/challenge", &[], Some(&base_body))
        .await?;
    if status != 201 {
        bail!("challenge failed ({status}): {challenge}");
    }
    let challenge_id = challenge["challengeId"]
        .as_str()
        .context("challengeId missing")?
        .to_string();
    let nonce = challenge["nonce"].as_str().context("nonce missing")?.to_string();
    let proof_msg = format!("airhand-enroll-v1\n{challenge_id}\n{nonce}");
    let proof = key.sign(proof_msg.as_bytes())?;

    // 3. 提交注册（autoApprove：直接以 GuestUser 接入，无需管理员审批）
    let mut submit = base_body;
    submit["challengeId"] = json!(challenge_id);
    submit["nonce"] = json!(nonce);
    submit["csrPem"] = json!(csr_pem);
    submit["ownershipProof"] = json!(B64.encode(&proof));
    let (status, submitted) = http
        .request("POST", "/api/v1/enrollments", &[], Some(&submit))
        .await?;
    if status != 201 {
        bail!("enrollment submit failed ({status}): {submitted}");
    }
    let enrollment_id = submitted["enrollmentId"]
        .as_str()
        .context("enrollmentId missing")?
        .to_string();
    if submitted["status"] != json!("approved") {
        println!("enrollment {enrollment_id} submitted for web device '{name}' (auto-approving)…");
    }

    // 4. 轮询结果（autoApprove 时通常第一次就是 approved）
    let poll_msg = format!("airhand-enroll-poll-v1\n{enrollment_id}");
    let poll_proof = B64.encode(key.sign(poll_msg.as_bytes())?);
    let path = format!("/api/v1/enrollments/{enrollment_id}/poll");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30 * 60);
    let approved = loop {
        let (status, res) = http
            .request("POST", &path, &[], Some(&json!({"proof": poll_proof})))
            .await?;
        if status != 200 {
            bail!("enrollment poll failed ({status}): {res}");
        }
        match res["status"].as_str().unwrap_or("") {
            "approved" => break res,
            "pending" => {
                if tokio::time::Instant::now() >= deadline {
                    bail!("timed out waiting for enrollment approval");
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            "denied" => bail!(
                "enrollment denied: {}",
                res["reason"].as_str().unwrap_or("(no reason)")
            ),
            "expired" => bail!("enrollment expired"),
            other => bail!("unexpected enrollment status: {other}"),
        }
    };

    let device_id = approved["deviceId"].as_str().context("deviceId missing")?.to_string();
    let cert_pem = approved["certificatePem"]
        .as_str()
        .context("certificatePem missing")?
        .to_string();
    let device_ca_pem = approved["deviceCaPem"].as_str().unwrap_or("").to_string();
    let control_ca_pem = approved["controlPlaneCaPem"].as_str().unwrap_or(ca_pem).to_string();

    std::fs::create_dir_all(data)
        .with_context(|| format!("can't create {}", data.display()))?;
    write_private(&data.join("device-cert.pem"), cert_pem.as_bytes())?;
    write_private(&data.join("device-key.pem"), key_pem.as_bytes())?;
    write_private(&data.join("device-ca.pem"), device_ca_pem.as_bytes())?;
    write_private(&data.join("control-ca.pem"), control_ca_pem.as_bytes())?;
    write_private(&data.join("audit.key"), &audit_pkcs8)?;
    let device_doc = json!({
        "controlUrl": control_url,
        "deviceId": device_id,
        "shortCode": approved["shortCode"].as_str().unwrap_or(""),
        "certFile": "device-cert.pem",
        "keyFile": "device-key.pem",
        "deviceCaFile": "device-ca.pem",
        "controlCaFile": "control-ca.pem",
        "name": name,
    });
    write_private(&data.join("device.json"), device_doc.to_string().as_bytes())?;

    // 5. 可选：绑定租户 token 提权（保存到 tenant-token.txt，0600；运行时优先 AIRHAND_TENANT_TOKEN 环境变量）
    if let Some(token) = token.map(str::trim).filter(|s| !s.is_empty()) {
        let client = ControlHttp::with_client_cert(control_url, &control_ca_pem, &cert_pem, &key_pem)?;
        let (status, res) = client
            .request(
                "POST",
                "/api/v1/client/token",
                &[],
                Some(&json!({"token": token})),
            )
            .await?;
        if status != 200 {
            bail!("token binding failed ({status}): {res}");
        }
        write_private(&data.join("tenant-token.txt"), token.as_bytes())?;
        println!(
            "bound tenant token: role={} shortCode={}",
            res["roleLabel"].as_str().unwrap_or("?"),
            res["shortCode"].as_str().unwrap_or("?")
        );
    }
    println!(
        "{}",
        serde_json::json!({
            "deviceId": device_id,
            "shortCode": approved["shortCode"].as_str().unwrap_or(""),
            "data": data,
            "ok": true
        })
    );
    Ok(())
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("can't write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 运行时读取的 `device.json` 结构（与 enroll 写入的一致）。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DeviceConfig {
    #[serde(rename = "controlUrl")]
    pub control_url: String,
    #[serde(rename = "deviceId")]
    pub device_id: String,
    /// 控制面分配的 6 位 ID（获取成功后由客户端写入本地 device.json）
    #[serde(rename = "shortCode", default)]
    pub short_code: Option<String>,
    #[serde(rename = "certFile", default = "default_cert")]
    pub cert_file: String,
    #[serde(rename = "keyFile", default = "default_key")]
    pub key_file: String,
    #[serde(rename = "deviceCaFile", default = "default_device_ca")]
    pub device_ca_file: String,
    #[serde(rename = "controlCaFile", default = "default_control_ca")]
    pub control_ca_file: String,
    #[serde(default)]
    pub name: Option<String>,
}

fn default_cert() -> String {
    "device-cert.pem".into()
}
fn default_key() -> String {
    "device-key.pem".into()
}
fn default_device_ca() -> String {
    "device-ca.pem".into()
}
fn default_control_ca() -> String {
    "control-ca.pem".into()
}

impl DeviceConfig {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("device.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("can't read {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw).context("invalid device.json")?;
        Ok(cfg)
    }
}

/// 从 `device.json` 所在目录读取文本文件（PEM 等）。
pub fn read_data_file(dir: &Path, name: &str) -> Result<String> {
    let p = dir.join(name);
    std::fs::read_to_string(&p).with_context(|| format!("can't read {}", p.display()))
}

/// 校验 `device.json`：deviceId 必须是 UUID。
pub fn validate_device_config(cfg: &DeviceConfig) -> Result<()> {
    let clean: String = cfg.device_id.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("device.json deviceId is not a UUID: {}", cfg.device_id);
    }
    if cfg.control_url.trim().is_empty() {
        bail!("device.json controlUrl is empty");
    }
    Ok(())
}
