//! 协议 v11 的会话帧序号与授权校验（已移除 Noise / SPAKE2 / AEAD）。
//!
//! v11 的保密性只靠每段 QUIC/TLS 1.3：客户端↔中继、中继↔另一端，以及直连两端。帧仍是
//! `u32 长度 | 负载 | u64 明文计数`，计数用于多条路（中转/直连、帧流）之间的去重与排序，
//! 不做任何加密或认证。授权由控制面签发的 [`GrantTicket`] 完成（[`verify_grant`]）。
//!
//! 为了少改上层会话代码，这里保留旧的 [`Sealer`] / [`Opener`] / [`Secured`] / [`FileKeys`]
//! / [`Gate`] 类型和大部分方法名，只把加解密替换成 8 字节计数的追加/校验。

use std::time::Duration;

use airhand_proto::access::GrantTicket;
use airhand_proto::framing::{self, PREFIX};
use airhand_proto::intro::{
    ControllerIntro, COUNTER_LEN, PublicKey, SEAL_OVERHEAD, SessionMode, compatibility_key,
    safety_code,
};
use airhand_proto::minicbor::{self, Encode};
use airhand_proto::session::QualitySettings;
use airhand_proto::{Role, SESSION_VERSION, datagram};
use anyhow::{Context, Result, anyhow, bail};
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::io::AsyncRead;

use crate::wire::read_frame;

/// 每一步等待的最长时间
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

// ───────────────────────────── 身份（展示/兼容保留） ─────────────────────────────

/// 设备的长期 32 字节身份（v11 中用于兼容旧 UI 的 host_key/pairing 字段与展示；实际接入身份由
/// 控制面签发的设备证书 + 用户 JWT 承担）。
#[derive(Clone)]
pub struct Identity {
    private: [u8; 32],
    public: PublicKey,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("public", &hex(&self.public))
            .finish()
    }
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_private(rand::random())
    }

    pub fn from_private(private: [u8; 32]) -> Self {
        let public = curve25519_dalek::MontgomeryPoint::mul_base_clamped(private).to_bytes();
        Self { private, public }
    }

    pub fn private(&self) -> &[u8; 32] {
        &self.private
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.private = [0; 32];
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    unhex(s)
}

pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

// ───────────────────────────── 帧序号 ─────────────────────────────

/// 一条通道一个方向的发送端：追加 8 字节明文计数（从 0 开始）。
pub struct Sealer {
    counter: u64,
}

impl Sealer {
    pub(crate) fn new(start: u64) -> Self {
        Self { counter: start }
    }

    /// 把一帧（`u32 长度 | 负载`，预留了 [`SEAL_OVERHEAD`] 的容量）追加计数并更新长度前缀。
    pub fn seal_frame(&mut self, frame: &mut Vec<u8>) -> Result<()> {
        anyhow::ensure!(frame.len() >= PREFIX, "not a frame");
        self.seal_at(frame, PREFIX)?;
        let len = (frame.len() - PREFIX) as u32;
        frame[..PREFIX].copy_from_slice(&len.to_le_bytes());
        Ok(())
    }

    /// 追加计数到一段负载（不带长度前缀）
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + SEAL_OVERHEAD);
        out.extend_from_slice(plaintext);
        self.seal_at(&mut out, 0)?;
        Ok(out)
    }

    /// 数据报：`会话 ID | 种类 | 负载 | 计数`
    pub fn seal_datagram(&mut self, session_id: u64, kind: u8, packet: &[u8]) -> Result<Vec<u8>> {
        let len = datagram::HEADER + packet.len() + SEAL_OVERHEAD;
        anyhow::ensure!(len <= datagram::MAX, "datagram payload too large");
        let mut d = Vec::with_capacity(len);
        d.extend_from_slice(&datagram::header(session_id, kind));
        d.extend_from_slice(packet);
        self.seal_at(&mut d, datagram::HEADER)?;
        Ok(d)
    }

    pub(crate) fn seal_control(
        &mut self,
        session_id: u64,
        msg: &impl Encode<()>,
    ) -> Result<Vec<u8>> {
        let mut d = Vec::with_capacity(64);
        d.extend_from_slice(&datagram::header(session_id, datagram::CONTROL));
        minicbor::encode(msg, &mut d).expect("writing to a Vec can't fail");
        anyhow::ensure!(
            d.len() + SEAL_OVERHEAD <= datagram::MAX,
            "datagram payload too large"
        );
        self.seal_at(&mut d, datagram::HEADER)?;
        Ok(d)
    }

    fn seal_at(&mut self, buf: &mut Vec<u8>, _start: usize) -> Result<()> {
        let c = self.counter;
        self.counter = c.checked_add(1).context("frame counter exhausted")?;
        buf.extend_from_slice(&c.to_le_bytes());
        Ok(())
    }
}

/// 帧末尾的 8 字节明文计数
pub fn counter_of(frame: &[u8]) -> Option<u64> {
    if frame.len() < COUNTER_LEN {
        return None;
    }
    let at = frame.len() - COUNTER_LEN;
    Some(u64::from_le_bytes(frame[at..].try_into().ok()?))
}

/// 一条通道一个方向的接收端
pub struct Opener {
    order: Order,
}

enum Order {
    /// 控制/大块通道：必须是下一个
    Next(u64),
    /// 画面/声音/数据报：滑动窗口挡重放、允许乱序
    Window(ReplayWindow),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenError {
    #[error("a session frame is too short")]
    Short,
    #[error("a session frame was dropped, reordered or replayed")]
    Reordered,
    #[error("a session frame failed authentication")]
    Authentication,
}

impl Opener {
    pub(crate) fn new(ordered: bool) -> Self {
        Self {
            order: if ordered {
                Order::Next(0)
            } else {
                Order::Window(ReplayWindow::default())
            },
        }
    }

    pub(crate) fn expected(&self) -> u64 {
        match &self.order {
            Order::Next(n) => *n,
            Order::Window(w) => w.top,
        }
    }

    pub(crate) fn is_fresh(&self, c: u64) -> bool {
        match &self.order {
            Order::Next(n) => c == *n,
            Order::Window(w) => w.fresh(c),
        }
    }

    /// 校验计数并截掉 8 字节计数尾巴。
    pub fn open(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        let len = self.open_in_place(buf)?.len();
        buf.truncate(len);
        Ok(())
    }

    pub(crate) fn open_in_place<'a>(&mut self, buf: &'a mut [u8]) -> Result<&'a [u8], OpenError> {
        let c = counter_of(buf).ok_or(OpenError::Short)?;
        if !self.is_fresh(c) {
            return Err(OpenError::Reordered);
        }
        let at = buf.len() - COUNTER_LEN;
        match &mut self.order {
            Order::Next(next) => *next = c.saturating_add(1),
            Order::Window(w) => w.accept(c),
        }
        Ok(&buf[..at])
    }
}

#[derive(Default)]
struct ReplayWindow {
    top: u64,
    seen: u128,
}

impl ReplayWindow {
    fn fresh(&self, c: u64) -> bool {
        if c >= self.top {
            return true;
        }
        let back = self.top - 1 - c;
        back < 128 && self.seen & (1 << back) == 0
    }

    fn accept(&mut self, c: u64) {
        if c >= self.top {
            let shift = c - self.top + 1;
            self.seen = if shift >= 128 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.top = c.saturating_add(1);
        } else {
            self.seen |= 1 << (self.top - 1 - c);
        }
    }
}

// ───────────────────────────── 会话通道 ─────────────────────────────

pub struct LaneKeys {
    pub sealer: Sealer,
    pub opener: Opener,
}

/// 会话各通道的计数端。v11 不再有握手密钥派生，全部从 0 开始。
pub struct Secured {
    /// 对端身份（由 GrantTicket 里的设备 ID 派生；仅展示/兼容）
    pub peer: PublicKey,
    pub safety: String,
    pub video: Vec<LaneKeys>,
    pub bulk: LaneKeys,
    pub audio: LaneKeys,
    pub datagrams: LaneKeys,
    pub files: FileKeys,
}

impl Secured {
    pub(crate) fn plain(peer: PublicKey, safety: String) -> Self {
        let lane = |ordered: bool| LaneKeys {
            sealer: Sealer::new(0),
            opener: Opener::new(ordered),
        };
        Self {
            peer,
            safety,
            video: (0..airhand_proto::MAX_STREAMS).map(|_| lane(false)).collect(),
            bulk: lane(true),
            audio: lane(false),
            datagrams: lane(false),
            files: FileKeys,
        }
    }
}

/// 剪贴板文件通道：每个取用编号独立计数（无密钥）。
pub struct FileKeys;

impl FileKeys {
    pub fn sealer(&self, _fetch: u32) -> Sealer {
        Sealer::new(0)
    }

    pub fn opener(&self, _fetch: u32) -> Opener {
        Opener::new(true)
    }

    #[cfg(test)]
    pub(crate) fn test_pair() -> (Self, Self) {
        (Self, Self)
    }
}

#[cfg(test)]
pub(crate) fn test_lane(ordered: bool) -> (Sealer, Opener) {
    (Sealer::new(0), Opener::new(ordered))
}

// ───────────────────────────── GrantTicket 与 v11 握手 ─────────────────────────────

/// 验证控制面签发的 GrantTicket（Ed25519），返回 claims；校验版本、有效期与 Scope 位图。
pub fn verify_grant(grant_cbor: &[u8], public_key: &[u8; 32], now_ms: u64) -> Result<airhand_proto::access::GrantClaims> {
    let ticket: GrantTicket = minicbor::decode(grant_cbor).context("invalid GrantTicket CBOR")?;
    if ticket.version != 1 {
        bail!("unsupported GrantTicket version {}", ticket.version);
    }
    if !airhand_proto::access::validate_scope_bits(ticket.scopes) {
        bail!("invalid scopes in GrantTicket");
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&ticket.signing_bytes(), &ticket.signature)
        .map_err(|_| anyhow!("invalid GrantTicket signature"))?;
    let claims = ticket.claims();
    if now_ms > claims.connect_deadline_ms {
        bail!("GrantTicket expired before connect");
    }
    if now_ms > claims.expires_at_ms {
        bail!("GrantTicket session window expired");
    }
    Ok(claims)
}

/// 工具参数摘要：规范化为紧凑 JSON 字节后做 SHA-256（控制端计算、被控端与 PermitToken 绑定）。
pub fn digest_args(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// 验证控制面签发的高风险动作许可 PermitToken（Ed25519），校验版本与有效期窗口。
pub fn verify_permit(
    permit_cbor: &[u8],
    public_key: &[u8; 32],
    now_ms: u64,
) -> Result<airhand_proto::access::PermitClaims> {
    let token: airhand_proto::access::PermitToken =
        minicbor::decode(permit_cbor).context("invalid PermitToken CBOR")?;
    if token.version != 1 {
        bail!("unsupported PermitToken version {}", token.version);
    }
    let claims = token.claims();
    let signing = minicbor::to_vec(&claims).context("re-encoding PermitClaims")?;
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&signing, &token.signature)
        .map_err(|_| anyhow!("invalid PermitToken signature"))?;
    if claims.expires_at_ms <= claims.issued_at_ms {
        bail!("invalid PermitToken validity window");
    }
    if now_ms > claims.expires_at_ms {
        bail!("PermitToken expired");
    }
    if claims.issued_at_ms > now_ms.saturating_add(30_000) {
        bail!("PermitToken issued in the future");
    }
    Ok(claims)
}

/// 控制端发起的会话入口：保存介绍与票据派生身份。
pub struct Initiator {
    pub intro: ControllerIntro,
    pub peer: PublicKey,
    pub safety: String,
}

pub struct InitiatorParams<'a> {
    /// 旧参数（v11 不使用控制码；保留供迁移期调用）
    pub code: u32,
    pub me: &'a Identity,
    pub host_key: Option<PublicKey>,
    pub pairing: Option<&'a str>,
    pub intro: &'a ControllerIntro,
}

fn seed32(peer: &PublicKey) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(peer).into()
}

/// v11 控制端：直接构造 Initiator，不再产生 Noise 首条消息。
pub fn initiate(p: InitiatorParams<'_>) -> Result<(Initiator, Vec<u8>)> {
    let _ = (p.code, p.me, p.pairing);
    let peer = p
        .host_key
        .unwrap_or_else(|| compatibility_key(Role::Host, &[0; 16], &[0; 16]));
    let safety = safety_code(&seed32(&peer));
    Ok((
        Initiator {
            intro: p.intro.clone(),
            peer,
            safety,
        },
        Vec::new(),
    ))
}

/// 由 GrantTicket 派生的对端展示身份（两端各自调用：对端角色 + 对端设备 ID + grant_id）。
pub fn peer_identity(
    peer_role: Role,
    peer_device_id: &[u8; 16],
    grant_id: &[u8; 16],
) -> (PublicKey, String) {
    let peer = compatibility_key(peer_role, peer_device_id, grant_id);
    let safety = safety_code(&seed32(&peer));
    (peer, safety)
}

/// 由已校验的 GrantTicket 构造控制端 Initiator（v11 正常路径）。
pub fn initiator_from_grant(
    intro: ControllerIntro,
    target_device_id: &[u8; 16],
    grant_id: &[u8; 16],
) -> Initiator {
    let (peer, safety) = peer_identity(Role::Host, target_device_id, grant_id);
    Initiator { intro, peer, safety }
}

pub struct Initiated {
    pub secured: Secured,
    /// 控制通道上被控端 → 控制端的接收端（计数 0 开始）
    pub opener: Opener,
    /// 控制通道上控制端 → 被控端的发送端（ControllerIntro 已用掉计数 0）
    pub sealer: Sealer,
}

impl Initiator {
    /// v11：把 ControllerIntro 作为控制通道第一帧发出（计数 0），返回通道计数端。
    pub async fn start(self, send: &mut quinn::SendStream) -> Result<Initiated> {
        let mut sealer = Sealer::new(0);
        let mut frame = framing::encode_with_spare(&self.intro, SEAL_OVERHEAD);
        sealer.seal_frame(&mut frame)?;
        tokio::time::timeout(STEP_TIMEOUT, send.write_all(&frame))
            .await
            .context("sending ControllerIntro timed out")??;
        let secured = Secured::plain(self.peer, self.safety);
        let opener = Opener::new(true);
        Ok(Initiated {
            secured,
            opener,
            sealer,
        })
    }
}

/// 被控端让不让控制端进来（v11：是否允许由 GrantTicket + 本机能力决定；旧方法保留兼容）
pub trait PairingAttempt: Send {
    fn code(&self) -> &str;
    fn complete(self: Box<Self>, key: PublicKey, name: &str) -> bool;
}

pub trait Gate: Send + Sync + 'static {
    fn identity(&self) -> Identity;
    fn begin_pairing(&self) -> Option<Box<dyn PairingAttempt + '_>> {
        None
    }
    fn is_known(&self, key: &PublicKey) -> bool;
    fn view_only(&self) -> tokio::sync::watch::Receiver<bool> {
        tokio::sync::watch::channel(false).1
    }
    fn terminal(&self) -> bool {
        false
    }
    fn application(&self) -> bool {
        false
    }
    fn extension(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Paired,
    Known,
}

pub struct Responded {
    pub secured: Secured,
    pub sealer: Sealer,
    pub opener: Opener,
    pub intro: ControllerIntro,
    pub admission: Admission,
}

pub struct AcceptParams<'a> {
    pub gate: &'a dyn Gate,
    /// 由 GrantTicket 派生的控制端展示身份
    pub peer: PublicKey,
    pub safety: String,
}

/// v11 被控端：从控制通道读取控制端的第一帧 `ControllerIntro`，校验会话版本与本机能力。
/// 不写握手回复（被控端的 `HostMsg::Hello` 由会话层在之后正常发送）。
pub async fn respond<R: AsyncRead + Unpin>(
    recv: &mut R,
    p: AcceptParams<'_>,
) -> Result<Responded> {
    let mut buf = Vec::new();
    let got = tokio::time::timeout(STEP_TIMEOUT, read_frame(recv, 64 * 1024, &mut buf))
        .await
        .context("waiting for ControllerIntro timed out")??;
    anyhow::ensure!(got, "the session closed before ControllerIntro");
    let mut opener = Opener::new(true);
    let plain = opener
        .open_in_place(&mut buf)
        .map_err(|e| anyhow!("bad ControllerIntro frame: {e}"))?;
    let mut intro: ControllerIntro = framing::decode_known(plain)
        .context("the controller's first frame isn't a valid ControllerIntro")?;
    if intro.version != SESSION_VERSION {
        bail!(
            "incompatible session version: controller {}, host {}",
            intro.version,
            SESSION_VERSION
        );
    }
    let locked = *p.gate.view_only().borrow();
    if locked && intro.mode == SessionMode::Desktop {
        intro.mode = SessionMode::ViewOnly;
    }
    match intro.mode {
        SessionMode::Terminal if locked || !p.gate.terminal() => {
            bail!("terminal session is not available on this host")
        }
        SessionMode::Application if locked || !p.gate.application() => {
            bail!("application session is not available on this host")
        }
        SessionMode::Extension(size) if locked || !size.valid() || !p.gate.extension() => {
            bail!("extension session is not available on this host")
        }
        _ => {}
    }
    let secured = Secured::plain(p.peer, p.safety);
    Ok(Responded {
        secured,
        sealer: Sealer::new(0),
        // 已经消费了计数 0（ControllerIntro），后续控制帧从 1 开始
        opener,
        intro,
        admission: Admission::Known,
    })
}

/// 从设备证书（PEM）的 SAN URI `airhand://tenant/<uuid>/device/<uuid>` 解析租户与设备 ID。
/// 控制面签发的设备证书带这个 URI；注册审批后桌面端据此保存 `[device]` 的租户和设备身份。
pub fn device_cert_ids(pem: &str) -> Option<([u8; 16], [u8; 16])> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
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
            return Some((tenant, device));
        }
    }
    None
}

/// 设备证书的到期时间（Unix 毫秒），用于到期前自动续期。
pub fn device_cert_not_after_ms(pem: &str) -> Option<i64> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
    Some(cert.validity().not_after.timestamp() * 1000)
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

/// 构造默认的会话介绍。
pub fn controller_intro(
    name: &str,
    os: &str,
    settings: QualitySettings,
    audio: bool,
    view: Vec<airhand_proto::session::StreamView>,
    privacy: bool,
) -> ControllerIntro {
    airhand_proto::intro::controller_intro(name, os, settings, audio, view, privacy)
}
