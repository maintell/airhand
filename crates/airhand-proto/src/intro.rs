//! 协议 v11 的会话介绍类型（没有 Noise/SPAKE2/握手消息）。
//!
//! 会话在 `GrantTicket` 授权与 `SessionReady` 之后建立：控制端在控制通道上的第一帧是
//! [`ControllerIntro`]，被控端据此开始采集/编码。帧仍然带 8 字节明文计数（[`COUNTER_LEN`]）用于
//! 多路去重与顺序校验，但不再做应用层加密（每段 QUIC/TLS 1.3 已保护传输）。

use minicbor::{self, Decode, Encode};

use crate::Role;

/// 设备/用户公钥（32 字节；v11 中主要用于展示与旧接口兼容）
pub type PublicKey = [u8; 32];

/// 每帧/每个数据报末尾的明文序号长度（替代旧密封单元的计数；不再有 16 字节 AEAD 标签）。
pub const COUNTER_LEN: usize = 8;

/// 帧预留的尾部空间（发送时追加 8 字节序号）。保留旧名称以减少上层调用改动。
pub const SEAL_OVERHEAD: usize = COUNTER_LEN;

/// 旧版握手消息大小上限（保留常量供外部引用）
pub const MAX_MSG: usize = 16 * 1024;

/// 直连 v2 握手绑定消息：控制端在直连控制流上发送的第一条消息。
/// 两端核对 `session_id`、`grant_id` 与本端活跃会话一致后才开始转发会话通道。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct DirectBind {
    #[n(0)]
    pub session_id: u64,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub grant_id: [u8; 16],
}

/// 控制端的介绍（v11：控制通道第一帧，`ControllerIntro.version` 必须为 `SESSION_VERSION`）。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct ControllerIntro {
    #[n(0)]
    pub version: u16,
    /// 控制端的名称（空字符串表示不知道）和系统
    #[n(1)]
    pub name: String,
    #[n(2)]
    pub os: String,
    /// 开始时的画质：被控端一开始就按它建编码器（之后的变化是 `ControllerMsg::Settings`）
    #[n(3)]
    pub settings: crate::session::QualitySettings,
    /// 开始时要不要声音（之后的变化是 `ControllerMsg::Audio`）
    #[n(4)]
    pub audio: bool,
    /// 开始时看哪几个显示器；空的是只看主显示器
    #[n(5)]
    pub view: Vec<crate::session::StreamView>,
    /// 开始时要不要防窥模式
    #[cbor(n(6), skip_if = "crate::session::is_false")]
    pub privacy: bool,
    /// 会话种类
    #[cbor(n(7), skip_if = "SessionMode::is_desktop")]
    pub mode: SessionMode,
    /// 路由偏好；省略按自动
    #[n(8)]
    pub route: Option<RoutePolicy>,
    /// 独立扩展屏相对本机桌面的位置
    #[n(9)]
    pub extension_position: Option<ExtensionPosition>,
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, Encode, Decode, serde::Serialize, serde::Deserialize,
)]
#[cbor(index_only)]
#[serde(rename_all = "camelCase")]
pub enum RoutePolicy {
    #[default]
    #[n(0)]
    Auto,
    #[n(1)]
    PreferDirect,
    #[n(2)]
    RelayOnly,
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, Encode, Decode, serde::Serialize, serde::Deserialize,
)]
#[cbor(index_only)]
#[serde(rename_all = "camelCase")]
pub enum ExtensionPosition {
    #[default]
    #[n(0)]
    Right,
    #[n(1)]
    Left,
    #[n(2)]
    Above,
    #[n(3)]
    Below,
}

/// 扩展屏的实际像素数，与视频编码的短边上限无关。允许竖屏，最多一块 8K 屏。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub struct ExtensionResolution {
    pub width: u32,
    pub height: u32,
}

impl ExtensionResolution {
    pub fn valid(self) -> bool {
        (320..=8192).contains(&self.width)
            && (320..=8192).contains(&self.height)
            && self.width * self.height <= 8192 * 4320
    }
}

/// 一次只允许一个明确的设备操作，不接受命令行或额外参数。不认识的操作必须拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, serde::Deserialize)]
#[cbor(index_only)]
#[serde(rename_all = "camelCase")]
pub enum DeviceAction {
    #[n(0)]
    LockScreen,
    #[n(1)]
    Restart,
    #[n(2)]
    Shutdown,
    /// 在 Android 上显示系统电源菜单，不等于关机。
    #[n(3)]
    PowerMenu,
}

/// 第 7 项原来是终端开关。保留桌面（省略）、终端（true）的编码，应用和仅观看用整数，扩展屏用 [4, 宽, 高]，设备操作用 [5, 操作]：
/// 不认识新模式的被控端必须解码失败，不能退回普通的桌面控制。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    #[default]
    Desktop,
    Terminal,
    Application,
    /// 只看桌面、听声音。会话中不能切换为控制模式。
    ViewOnly,
    /// 只传独立扩展屏，不在启动中或失败后回退到主屏。
    Extension(ExtensionResolution),
    /// 仅限已授权的双方，执行一次，返回结果就结束。
    DeviceAction(DeviceAction),
}

impl SessionMode {
    pub fn is_desktop(&self) -> bool {
        *self == Self::Desktop
    }
}

impl<C> Encode<C> for SessionMode {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Desktop => e.bool(false)?,
            Self::Terminal => e.bool(true)?,
            Self::Application => e.u8(2)?,
            Self::ViewOnly => e.u8(3)?,
            Self::Extension(size) => e.array(3)?.u8(4)?.u32(size.width)?.u32(size.height)?,
            Self::DeviceAction(action) => e.array(2)?.u8(5)?.encode(action)?,
        };
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for SessionMode {
    fn decode(d: &mut minicbor::Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        if d.datatype()? == minicbor::data::Type::Bool {
            return Ok(if d.bool()? {
                Self::Terminal
            } else {
                Self::Desktop
            });
        }
        if d.datatype()? == minicbor::data::Type::Array {
            return match (d.array()?, d.u8()?) {
                (Some(3), 4) => Ok(Self::Extension(ExtensionResolution {
                    width: d.u32()?,
                    height: d.u32()?,
                })),
                (Some(2), 5) => Ok(Self::DeviceAction(d.decode()?)),
                _ => Err(minicbor::decode::Error::message("unknown session mode")),
            };
        }
        match d.u8()? {
            2 => Ok(Self::Application),
            3 => Ok(Self::ViewOnly),
            _ => Err(minicbor::decode::Error::message("unknown session mode")),
        }
    }
}

/// 与旧 `ControllerIntro` 构造兼容的默认版本填充辅助。
pub fn controller_intro(
    name: &str,
    os: &str,
    settings: crate::session::QualitySettings,
    audio: bool,
    view: Vec<crate::session::StreamView>,
    privacy: bool,
) -> ControllerIntro {
    ControllerIntro {
        version: crate::SESSION_VERSION,
        name: name.to_string(),
        os: os.to_string(),
        settings,
        audio,
        view,
        privacy,
        mode: SessionMode::Desktop,
        route: None,
        extension_position: None,
    }
}

/// 由两个 16 字节设备 ID（或 grant id）派生一个与旧接口兼容的 32 字节公钥表示（不用于加密）。
pub fn compatibility_key(role: Role, a: &[u8; 16], b: &[u8; 16]) -> PublicKey {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([match role {
        Role::Host => 0u8,
        Role::Controller => 1u8,
        Role::Observe => 2u8,
        _ => 3u8,
    }]);
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// 由哈希派生的 6 位展示用安全码（兼容旧界面字段，不用于安全决策）。
pub fn safety_code(seed: &[u8; 32]) -> String {
    let n = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]) % 1_000_000;
    format!("{n:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_mode_roundtrip() {
        for mode in [
            SessionMode::Desktop,
            SessionMode::Terminal,
            SessionMode::Application,
            SessionMode::ViewOnly,
            SessionMode::Extension(ExtensionResolution { width: 1920, height: 1080 }),
            SessionMode::DeviceAction(DeviceAction::LockScreen),
        ] {
            let bytes = minicbor::to_vec(mode).unwrap();
            let back: SessionMode = minicbor::decode(&bytes).unwrap();
            assert_eq!(back, mode);
        }
    }

    #[test]
    fn intro_roundtrip() {
        let intro = controller_intro("pc", "Windows", Default::default(), true, vec![], true);
        let bytes = minicbor::to_vec(&intro).unwrap();
        let back: ControllerIntro = minicbor::decode(&bytes).unwrap();
        assert_eq!(back, intro);
        assert_eq!(back.version, 2);
    }
}
