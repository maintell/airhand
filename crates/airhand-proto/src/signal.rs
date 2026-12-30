//! v11 信令流消息：集中身份（设备 ID + 令牌）、GrantTicket 授权、审计批量与动作许可。
//!
//! * 客户端先完成 TLS（设备 mTLS + 服务器证书固定），再发 [`ClientHello`]（tenant_id/device_id 必须与证书一致）。
//! * Controller 第一条消息必须是 [`ClientMsg::Authenticate`]（用户 JWT），之后才能 [`ClientMsg::Connect`]。
//! * Host 第一条消息是 [`ClientMsg::Register`]。
//! * 授权通过的 `GrantTicket` 由控制面签发，中继原样转交；被控端回复 [`ClientMsg::IncomingDecision`] 后
//!   服务器向两端发 [`ServerMsg::SessionReady`]，会话通道才开始转发。
//! * 没有任何控制码、配对码、SPAKE2、Noise 握手或重连凭证。

use std::net::{IpAddr, SocketAddr};

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::cbor::open_enum;
use crate::{Role, SIGNAL_VERSION};

/// 16 字节设备/用户/租户 ID（UUID）
pub type Id16 = [u8; 16];

// ── 迁移期兼容类型（v11 线上不再使用；保留供未迁移的 UI/客户端编译） ──

/// 旧版固定控制码取回结构（v11 不再使用）
#[derive(Encode, Decode, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reclaim {
    #[n(0)]
    pub code: u32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub secret: [u8; 16],
}

/// 旧版重连凭证类型（v11 不再使用）
pub type ResumeToken = [u8; 16];

/// 控制端订阅列表上限（v11 使用 device_ids）
pub const MAX_WATCHED_DEVICES: usize = 128;

/// 旧版设备订阅项（v11 服务端按 device_ids 处理）
#[derive(Encode, Decode, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchedDevice {
    #[n(0)]
    pub code: u32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub resume: ResumeToken,
}

/// 旧版会话授权结果（v11 由 `ConnectResult.grant` 的 GrantTicket 承载）
#[derive(Debug, Clone)]
pub struct SessionGrant {
    pub session_id: u64,
    pub host_name: String,
    pub host_os: String,
    pub resume: ResumeToken,
    pub observed: SocketAddr,
}

/// 客户端的第一条消息。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    #[n(0)]
    pub version: u16,
    #[n(1)]
    pub role: Role,
    /// 名称（被控端/控制端在托盘里显示）
    #[n(2)]
    pub name: String,
    #[n(3)]
    pub os: String,
    /// 客户端应用版本（如 "0.6.0"）
    #[n(4)]
    pub app_version: String,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub tenant_id: Id16,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub device_id: Id16,
}

impl ClientHello {
    pub fn new(
        role: Role,
        name: String,
        os: String,
        app_version: String,
        tenant_id: Id16,
        device_id: Id16,
    ) -> Self {
        Self {
            version: SIGNAL_VERSION,
            role,
            name,
            os,
            app_version,
            tenant_id,
            device_id,
        }
    }
}

/// 服务器对 [`ClientHello`] 的回答，始终报告自己的版本。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    #[n(0)]
    pub version: u16,
    /// 单次粘贴经中转的字节上限。`None` 不限，`Some(0)` 只允许直连
    #[n(1)]
    pub file_limit: Option<u64>,
    /// 仅回答 Role::Observe：这个 QUIC 连接自己的来源地址
    #[n(2)]
    pub observed: Option<SocketAddr>,
    /// 服务器当前时间（Unix 毫秒）
    #[n(3)]
    pub server_time_ms: u64,
}

impl ServerHello {
    pub const fn new(file_limit: Option<u64>, server_time_ms: u64) -> Self {
        Self {
            version: SIGNAL_VERSION,
            file_limit,
            observed: None,
            server_time_ms,
        }
    }
}

/// 客户端 → 服务器（版本握手之后）。变体编号是线上的类型，不能改、不能复用。
#[derive(Encode, Decode, Debug, Clone)]
pub enum ClientMsg {
    /// 被控端上线（第一条消息；不再分配控制码/密钥）
    #[n(1)]
    Register,
    /// 控制端请求连接目标设备。`requested_scopes` 为 Scope 位图（见 `access`）
    #[n(2)]
    Connect {
        #[n(0)]
        req_id: u32,
        #[cbor(n(1), with = "minicbor::bytes")]
        target_device_id: Id16,
        #[n(2)]
        requested_scopes: u64,
    },
    /// 被控端对 `Incoming` 的决定
    #[n(3)]
    IncomingDecision {
        #[n(0)]
        session_id: u64,
        #[n(1)]
        accept: bool,
        #[n(2)]
        reason: Option<DenyReason>,
    },
    /// 控制端订阅设备在线状态（只接受已授权设备 ID，未授权 ID 不返回状态）
    #[n(4)]
    WatchDevices {
        #[n(0)]
        generation: u32,
        #[n(1)]
        device_ids: Vec<Id16>,
    },
    /// 控制端认证（第一条消息，带设备绑定的用户 JWT）
    #[n(5)]
    Authenticate {
        #[n(0)]
        user_token: String,
    },
    /// 审计事件批量上报：每项是一个已签名的 `AuditEvent` CBOR
    #[n(6)]
    AuditBatch {
        #[n(0)]
        batch_id: u64,
        #[n(1)]
        events: Vec<Vec<u8>>,
    },
    /// 高风险动作在线许可请求（由 Host 发出）
    #[n(7)]
    PermitRequest {
        #[n(0)]
        req_id: u32,
        #[n(1)]
        session_id: u64,
        #[n(2)]
        tool: String,
        /// Scope 位序号（0..=17）
        #[n(3)]
        scope: u32,
        #[cbor(n(4), with = "minicbor::bytes")]
        args_digest: [u8; 32],
    },
}

/// 服务器 → 客户端（版本握手之后）。变体编号是线上的类型，不能改、不能复用。
#[derive(Encode, Decode, Debug, Clone)]
pub enum ServerMsg {
    /// 被控端注册成功
    #[n(1)]
    Registered,
    /// 对 `Connect` 的应答
    #[n(2)]
    ConnectResult {
        #[n(0)]
        req_id: u32,
        /// GrantTicket 的规范 CBOR
        #[n(1)]
        grant: Option<Vec<u8>>,
        #[n(2)]
        error: Option<ConnectError>,
    },
    /// 通知被控端：有已授权的控制端请求会话
    #[n(3)]
    Incoming {
        #[n(0)]
        session_id: u64,
        #[n(1)]
        peer: Peer,
        /// GrantTicket 的规范 CBOR
        #[n(2)]
        grant: Vec<u8>,
        /// 服务器看到的被控端自己的公网地址
        #[n(3)]
        observed: SocketAddr,
    },
    /// 目标设备上线（等待中的控制端可重新 `Connect`）
    #[n(4)]
    HostOnline {
        #[n(0)]
        target_device_id: Id16,
    },
    /// 控制端订阅的设备在线状态完整快照
    #[n(5)]
    DevicePresence(#[n(0)] DevicePresence),
    /// 两端都可以打开会话通道了
    #[n(6)]
    SessionReady {
        #[n(0)]
        session_id: u64,
    },
    /// 会话结束/被拒绝/超时
    #[n(7)]
    SessionClosed {
        #[n(0)]
        session_id: u64,
        #[n(1)]
        reason: SessionCloseReason,
    },
    /// 连接需要管理员审批
    #[n(8)]
    ConnectPending {
        #[n(0)]
        req_id: u32,
        #[cbor(n(1), with = "minicbor::bytes")]
        approval_id: Id16,
        #[n(2)]
        expires_at_ms: u64,
    },
    /// 审计批量上报结果
    #[n(9)]
    AuditResult {
        #[n(0)]
        batch_id: u64,
        #[n(1)]
        accepted: u32,
        #[n(2)]
        rejected: Vec<AuditReject>,
    },
    /// 高风险动作许可结果
    #[n(10)]
    PermitResult {
        #[n(0)]
        req_id: u32,
        /// PermitToken 的规范 CBOR
        #[n(1)]
        permit: Option<Vec<u8>>,
        #[n(2)]
        error: Option<ConnectError>,
    },
}

impl ServerMsg {
    pub fn connect_result(req_id: u32, result: Result<Vec<u8>, ConnectError>) -> Self {
        let (grant, error) = match result {
            Ok(g) => (Some(g), None),
            Err(e) => (None, Some(e)),
        };
        ServerMsg::ConnectResult { req_id, grant, error }
    }
}

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct AuditReject {
    #[n(0)]
    pub event_id: String,
    #[n(1)]
    pub code: String,
}

/// 发起会话的控制端（服务器看到的：名称是控制端自己报的，IP 是服务器看到的）
#[derive(Encode, Decode, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    #[n(0)]
    pub name: String,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub device_id: Id16,
    #[n(2)]
    pub ip: IpAddr,
}

open_enum! {
    /// 服务器为什么不让连/动作被拒。不认识的原因（服务器版本更新）是 `Unknown`
    pub enum ConnectError {
        /// 目标设备不存在或未注册
        NotFound = 0 => "notFound",
        RateLimited = 1 => "rateLimited",
        Busy = 2 => "busy",
        Offline = 3 => "offline",
        /// 策略拒绝 / scope 不允许
        Forbidden = 4 => "forbidden",
        ApprovalDenied = 5 => "approvalDenied",
        ApprovalExpired = 6 => "approvalExpired",
        HostDenied = 7 => "hostDenied",
        Expired = 8 => "expired",
        Internal = 9 => "internal",
    }
}

open_enum! {
    pub enum SessionCloseReason {
        HostDenied = 0 => "hostDenied",
        PolicyDenied = 1 => "policyDenied",
        Timeout = 2 => "timeout",
        Revoked = 3 => "revoked",
        Busy = 4 => "busy",
        Expired = 5 => "expired",
        Transport = 6 => "transport",
        Replaced = 7 => "replaced",
        Internal = 8 => "internal",
    }
}

open_enum! {
    pub enum DenyReason {
        UserDeclined = 0 => "userDeclined",
        PolicyDenied = 1 => "policyDenied",
        ScopeNotAllowed = 2 => "scopeNotAllowed",
        Busy = 3 => "busy",
        Internal = 4 => "internal",
    }
}

#[derive(Encode, Decode, Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct DevicePresence {
    #[n(0)]
    pub generation: u32,
    #[n(1)]
    pub online: Vec<Id16>,
    #[n(2)]
    pub offline: Vec<Id16>,
}

/// [`ServerMsg::ConnectResult`] 的结果。两个都没有（不该发生）当作 `ConnectError::Unknown`
pub fn connect_outcome(
    grant: Option<Vec<u8>>,
    error: Option<ConnectError>,
) -> Result<Vec<u8>, ConnectError> {
    match (grant, error) {
        (Some(g), _) => Ok(g),
        (None, e) => Err(e.unwrap_or(ConnectError::Unknown(u32::MAX))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_roundtrip() {
        let h = ClientHello::new(
            Role::Host,
            "PC".into(),
            "Windows".into(),
            "0.6.0".into(),
            [1; 16],
            [2; 16],
        );
        let back: ClientHello = minicbor::decode(&minicbor::to_vec(&h).unwrap()).unwrap();
        assert_eq!(back, h);
        assert_eq!(back.version, 11);
    }

    #[test]
    fn connect_roundtrip_and_errors_keep_unknown() {
        let m = ClientMsg::Connect {
            req_id: 7,
            target_device_id: [3; 16],
            requested_scopes: 3,
        };
        let back: ClientMsg = minicbor::decode(&minicbor::to_vec(&m).unwrap()).unwrap();
        matches!(back, ClientMsg::Connect { req_id: 7, .. });
        let err = connect_outcome(None, Some(ConnectError::Forbidden)).unwrap_err();
        assert_eq!(err, ConnectError::Forbidden);
        assert!(matches!(connect_outcome(None, None).unwrap_err(), ConnectError::Unknown(_)));
    }

    #[test]
    fn server_message_roundtrip() {
        let msg = ServerMsg::Incoming {
            session_id: 42,
            peer: Peer { name: "A".into(), device_id: [9; 16], ip: "10.0.0.5".parse().unwrap() },
            grant: vec![1, 2, 3],
            observed: "203.0.113.5:4000".parse().unwrap(),
        };
        let back: ServerMsg = minicbor::decode(&minicbor::to_vec(&msg).unwrap()).unwrap();
        match back {
            ServerMsg::Incoming { session_id, peer, grant, .. } => {
                assert_eq!(session_id, 42);
                assert_eq!(peer.device_id, [9; 16]);
                assert_eq!(grant, vec![1, 2, 3]);
            }
            _ => panic!("wrong variant"),
        }
    }
}
