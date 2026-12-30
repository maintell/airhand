//! 控制端服务：维护与服务器的连接（自动重连），管理多个并发会话。
//!
//! 与界面无关。三种界面（桌面版的 WebView、网页控制台的浏览器、Android）用同一套接口：
//!
//! * 界面 → 服务：[`ControllerService::connect`] 开始会话（[`ConnectOptions`]），之后都是 [`Command`]（JSON 形状三边一样）；
//! * 服务 → 界面：会话的画面、光标、声音是媒体包（[`airhand_proto::media`]，原样转交），
//!   其它是 [`SessionEvent`]（JSON），都交给 [`SessionUi`]。
//!
//! 界面的 JSON 全都是 camelCase：字段名、枚举值（`"h264"`、`"android"`、`"quickSettings"`）、
//! 带字段的枚举用一个字段标明是哪一种（命令 `cmd`、事件和输入 `type`、问题和提示 `kind`）。
//! 样例见 `crates/airhand-link/tests/protocol.json`，三种界面的测试都读它。
//!
//! 界面和本服务可以在同一台电脑上（桌面版、Android），也可以是经网络连过来的浏览器（网页版），
//! 区别见 [`Frontend`]。
//!
//! # 被控端掉线后的重连
//!
//! 会话断了由控制台决定是否重连（再调用一次 [`ControllerService::connect`]）。连上时得到的重连凭证
//!（[`SessionInfo::resume`]，见 `airhand_proto::signal` 模块说明）由控制台保管，重连时带上：
//! 这样的重连不会被服务器当成猜码而限速。被控端不在线时 `connect` 返回 [`Problem::HostOffline`]，
//! 被控端重新上线时服务器通知，本服务调用 [`HostOnline`]，控制台这时再连一次即可，等待期间不需要反复尝试。
//! 与服务器的连接断过之后服务器不再记得谁在等谁，控制台在重新连上服务器时再连一次（还不在线的话会重新登记）。
//!
//! 凭证作废了（被控端的用户断开过所有控制端，或者换了控制码）时 `connect` 返回 [`Problem::Kicked`]：
//! 自动重连就此停下；用户自己要连的（例如从"我的设备"打开）就不带凭证再连一次。
//!
//! # 端到端加密
//!
//! `connect` 发起会话时就带着握手的第一条消息（[`crate::secure::initiate`]，协议见 `airhand_proto::intro`），
//! 服务器批准之后在控制通道上做完（[`establish`]），之后每条通道的每一帧都是密文。本机的身份（[`Identity`]）由平台保存，
//! 启动服务时给进来；被控端的公钥由界面保管（"我的设备"，和重连凭证一样，见 [`ConnectOptions::host_key`]）：
//!
//! * 第一次连（界面没有它的公钥）：记下对方的公钥（[`SessionInfo::host_key`]），界面保存下来；
//! * 之后只认它：对不上返回 [`Problem::HostKeyChanged`]，不自动重连，由用户决定要不要相信新的身份
//!   （不带公钥再连一次）；
//! * 被控端要求配对时返回 [`Problem::PairingRequired`]：界面请用户输入对方托盘里的配对码，带着它再连一次
//!   （[`ConnectOptions::pairing`]）。配对之后被控端记住本机，以后不用再输；
//! * [`SessionInfo::safety`] 是安全码：被控端显示的是同一个，第一次连接时两边的人可以对一下。
//!
//! # 通道和数据报
//!
//! 一条服务器连接上可能有好几个会话：连接的 [`Router`] 按会话 ID 把被控端的通道（单向流）和数据报
//! （声音、控制数据报）交给对应的会话（见 [`crate::lanes`]），会话的 [`HostReceiver`] 把它们解密、交出来。
//!
//! # 直连
//!
//! 会话开始之后被控端发来候选地址，控制端从连服务器的那个 endpoint 连过去（见 [`crate::direct`]）。
//! 直连接上不等于媒体走直连；只有被控端把画面、声音换过去时 [`SessionEvent::Stats`] 的 `direct` 才是 true。
//!
//! # 麦克风
//!
//! 被控端用 [`SessionEvent::Mic`] 说明它能不能接麦克风。
//! 界面打开麦克风（[`Command::Mic`]）之后自己采集、编码，把打好的声音包交给 [`ControllerService::mic`]：
//! 这里带上之前几包的副本、加密，发成声音数据报（走画面来的那条路）。界面不知道有冗余、有几条路。
//!
//! # 手柄
//!
//! 被控端用 [`SessionEvent::Gamepad`] 说明它能不能接手柄（见 `airhand_proto::session` 的"手柄"），能接时界面把本机
//! 手柄的状态当作输入发过去（`{"type":"gamepad","pad":0,...}`、拔掉时 `gamepadRemoved`，和键盘鼠标在同一个
//! [`Command::Input`] 里），游戏让手柄震动时收到 [`SessionEvent::Rumble`]。同一个手柄只有摇杆、扳机变了的相邻几个状态
//! 在排队时合并；不在原位的手柄每隔一会儿再发一次，丢掉排着的输入时补上每个手柄现在的样子：被控端放回原位之后
//! 按着不动的不会一直是松开的（见 [`queue`]）。
//!
//! # 防窥模式
//!
//! 被控端用 [`SessionEvent::Privacy`] 说明它能不能开、开着没有（见 `airhand_proto::session` 的"防窥模式"），
//! 界面用 [`Command::Privacy`] 打开、关闭。断线重连时界面在连接选项里带上它（[`ConnectOptions::privacy`]）：
//! 被控端一开始就保持着，本机屏幕不会在重连的间隙露出来。
//!
//! # 远程终端
//!
//! 连接选项里带上 [`ConnectOptions::terminal`] 是终端会话（见 `airhand_proto::terminal`）：对方不传画面，界面用
//! [`Command::TerminalOpen`] 开终端，输入是 [`Command::TerminalInput`]，输出是 [`SessionEvent::TerminalOutput`]（解好的文字）。
//! 界面显示了多少就用 [`Command::TerminalAck`] 确认多少：对方发出去、没确认的输出有上限，界面处理不过来时不会在中间越积越多。
//! 会话断了照常重连，带着 [`SessionEvent::TerminalOpened`] 给的 `token` 和收到了哪里再开，就接回原来的终端。

mod cursor;
mod link;
mod queue;
mod receiver;
mod session;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::direct;
use crate::files::{Files, Provider, RemoteOffer};
use crate::lanes::Router;
use crate::secure::{self, Identity};
use crate::tasks::OwnedTask;
use crate::wire::{read_msg, write_msg};
use airhand_proto::files::FileMsg;
use airhand_proto::framing;
use airhand_proto::intro::{
    ControllerIntro, DeviceAction, ExtensionPosition, RoutePolicy, SEAL_OVERHEAD, SessionMode,
};
use airhand_proto::media;
use airhand_proto::session::{
    Annotation, ControllerMsg, DeviceActionStatus, HostMsg, InputEvent, MAX_CLIPBOARD_TEXT,
    QualitySettings, StreamView, VirtualDisplaySettings, VirtualMonitor,
};
use airhand_proto::signal::{
    ClientMsg, DevicePresence, MAX_WATCHED_DEVICES, ResumeToken, ServerMsg, SessionGrant,
    connect_outcome,
};
use airhand_proto::access::parse_scope_names;
use airhand_proto::terminal::{MAX_INPUT, Resume, TermRequest, TermSize};
use airhand_proto::{MAX_SIGNAL_MSG, Role};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use quinn::{Connection, Endpoint};
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tracing::{debug, info, warn};

use crate::net::{self, LinkConfig, Reconnect, Report};
use crate::{Problem, ServerState};

/// 每个会话等待 HostMsg::ToolResult 的 oneshot 表（req_id → 等待者）
pub(crate) type ToolPending = Arc<Mutex<HashMap<u32, oneshot::Sender<Result<(), String>>>>>;
pub use link::{Established, establish};
pub use receiver::{FromHost, HostReceiver};
pub use session::{AvailableTerminal, NoticeView, SessionEvent, SessionUi, UiClosed};

/// 桌面版检查本机剪贴板变化的间隔
pub const CLIPBOARD_POLL: Duration = Duration::from_millis(300);

fn parse_uuid(s: &str) -> Option<[u8; 16]> {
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

fn format_uuid(b: &[u8; 16]) -> String {
    let h = secure::hex(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn ready_result_from_close(reason: airhand_proto::signal::SessionCloseReason) -> Problem {
    use airhand_proto::signal::SessionCloseReason as R;
    match reason {
        R::HostDenied => Problem::HostDenied,
        R::PolicyDenied => Problem::PolicyDenied,
        R::Timeout => Problem::ServerTimeout,
        R::Revoked => Problem::Kicked,
        R::Busy => Problem::HostBusy,
        R::Expired => Problem::SessionEnded,
        R::Transport => Problem::ServerLost { detail: "transport error".into() },
        R::Replaced => Problem::SessionEnded,
        R::Internal => Problem::failed("server internal error"),
        R::Unknown(n) => Problem::failed(format!("session closed (reason {n})")),
    }
}

/// 大块通道（剪贴板）最多排着这么多条：网络慢的时候再复制，丢掉的是这一次（之前排着的发完了就轮到下一次）
const BULK_QUEUE: usize = 4;
/// 麦克风的声音包最多排着这么多个没发出去（约 320 ms），再多就丢：本来就是数据报
const MIC_QUEUE: usize = 16;
/// 本机刚公告了文件时，输入最多扣住这么久等被控端放好（见 [`ControllerService::command`] 的输入）
const HOLD_INPUT: Duration = Duration::from_secs(1);

/// 发给被控端的文件消息（见 [`crate::files::Peer`]）：控制通道上的经命令队列，大块通道上的（公告、列表）经大块通道。
/// 会话结束时（[`Files::close`]）放开它们
struct ControllerPeer(Mutex<Option<(queue::Sender, mpsc::Sender<Bytes>)>>);

impl crate::files::Peer for ControllerPeer {
    fn send(&self, msg: FileMsg) -> bool {
        let Some((tx, bulk)) = self.0.lock().unwrap().clone() else {
            return false;
        };
        let msg = ControllerMsg::Files(Some(msg));
        match msg.lane() {
            airhand_proto::SessionLane::Bulk => {
                let b = framing::encode_with_spare(&msg, SEAL_OVERHEAD);
                b.len() <= airhand_proto::MAX_BULK_MSG && bulk.try_send(Bytes::from(b)).is_ok()
            }
            _ => tx.send(msg).is_ok(),
        }
    }

    fn close(&self) {
        self.0.lock().unwrap().take();
    }
}

/// 本机剪贴板里有了什么（[`ClipboardSync::poll`]）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clip {
    Text(String),
    /// 图片本身：多个会话共用一次后台 PNG 编码与像素哈希（哈希只用来抑制本机回声，不发给对方）。
    Image {
        png: Bytes,
        pixel_hash: u64,
    },
    /// 复制了文件（用户选中的那几个路径，见 [`crate::files`]）
    Files(Vec<std::path::PathBuf>),
}

/// 本机剪贴板的双向同步（桌面版；实现见客户端的 `clipboard.rs`）。
pub trait ClipboardSync: Send + 'static {
    /// 切换观看权限时丢掉上一次同步状态，恢复后只转发新复制的内容。
    fn reset(&mut self);

    /// 每隔 [`CLIPBOARD_POLL`] 调用一次，只取已完成的读取结果；不得执行或等待系统剪贴板 IO。
    fn poll(&mut self) -> Option<Clip>;
    /// 写入被控端复制的文本
    fn apply(&self, text: String);
    /// 被控端复制了文件：放进本机剪贴板，本机有程序粘贴时才去取（见 [`crate::files`]）。放好了（放不了也要）调用
    /// [`RemoteOffer::ready`]。默认：这个平台放不了
    fn apply_files(&self, offer: RemoteOffer) {
        offer.ready();
    }
}

/// 控制台在哪里。
pub enum Frontend {
    /// 桌面控制台：本服务同步这台电脑的剪贴板
    Desktop {
        clipboard: Box<dyn ClipboardSync>,
        /// 是否同步剪贴板（之后可用 [`Command::ClipboardSync`] 切换）
        sync: bool,
    },
    /// 剪贴板由界面自己同步（网页控制台的浏览器、Android）：被控端复制的文本作为
    /// [`SessionEvent::Clipboard`] 交给界面，界面复制的文本用 [`Command::Clipboard`] 发给被控端。
    ///
    /// 不管哪种界面，画面都由界面在最后一段（IPC / 网络）之后确认（[`Command::Ack`]），
    /// 被控端的在途帧控制因此把这一段也算进去，这段慢的时候画面不会在中间越积越多。
    Browser,
}

/// 服务器通知：目标设备（UUID）重新上线了，在等它的会话（[`Problem::HostOffline`]）现在重连
pub type HostOnline = Arc<dyn Fn([u8; 16]) + Send + Sync>;

struct DeviceWatch {
    generation: u32,
    devices: Vec<[u8; 16]>,
    notify: Arc<dyn Fn(&DevicePresence) + Send + Sync>,
}

/// 界面对一个会话的操作。JSON：`{"cmd": "input", "sid": 1, "events": [{"type": "releaseAll"}]}`，三种界面一样
/// （桌面版和网页版经 WebSocket，见 [`crate::console`]；Android 经 JNI）。
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "cmd", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Command {
    /// 输入事件（同一批里相邻的鼠标移动会合并）
    Input {
        sid: u32,
        events: Vec<InputEvent>,
    },
    Settings {
        sid: u32,
        settings: QualitySettings,
    },
    /// 请被控端马上给第 `stream` 路画面编一个关键帧（解码器出错、刚切回这个会话）
    Keyframe {
        sid: u32,
        #[serde(default)]
        stream: u8,
    },
    /// 应用会话：选择一个窗口、停止采集并刷新列表，或调整已选窗口的大小。
    Application {
        sid: u32,
        window: Option<u32>,
        size: Option<[u32; 2]>,
    },
    /// 只看被控端的第 `index` 个显示器（这一路画面的大小只看画质设置）
    Display {
        sid: u32,
        index: u8,
    },
    /// 看被控端的哪几个显示器：第 `i` 项是第 `i` 路画面，带着它按显示的大小要的短边上限
    /// （见 `airhand_proto::session` 的"多屏"）
    View {
        sid: u32,
        streams: Vec<StreamView>,
    },
    /// 开启 / 关闭声音传输
    Audio {
        sid: u32,
        enabled: bool,
    },
    /// 只静音被控端的默认输出，和本机要不要播放声音无关
    HostMute {
        sid: u32,
        on: bool,
    },
    ViewOnly {
        sid: u32,
        on: bool,
    },
    /// 打开 / 关闭本机的麦克风（见模块说明的"麦克风"）：打开之后界面把声音包交给 [`ControllerService::mic`]。
    /// 被控端不支持时什么也不做
    Mic {
        sid: u32,
        enabled: bool,
    },
    Camera {
        sid: u32,
        generation: u32,
    },
    Annotate {
        sid: u32,
        generation: u32,
        action: Annotation,
    },
    /// 打开 / 关闭被控端的防窥模式（见模块说明的"防窥模式"）。被控端不支持时什么也不做
    Privacy {
        sid: u32,
        on: bool,
    },
    /// 兼容旧控制台的桌面内开关。独立扩展屏用 [`ConnectOptions::extension`]。
    Extend {
        sid: u32,
        on: bool,
    },
    OrientExtension {
        sid: u32,
        landscape: bool,
    },
    PositionExtension {
        sid: u32,
        position: ExtensionPosition,
    },
    VirtualDisplay {
        sid: u32,
        settings: VirtualDisplaySettings,
    },
    VirtualLayout {
        sid: u32,
        monitors: Vec<VirtualMonitor>,
    },
    /// 把界面复制的文本发给被控端（网页版、Android：剪贴板由界面自己读）。走大块通道，网络慢、
    /// 前面还排着好几次没发完时丢掉这一次
    Clipboard {
        sid: u32,
        text: String,
    },
    /// 打开 / 关闭剪贴板同步（桌面版：由本服务同步这台电脑的剪贴板）
    ClipboardSync {
        sid: u32,
        enabled: bool,
    },
    /// 界面这边的剪贴板换成了文字以外的东西、清空了（网页版、Android：界面自己读剪贴板）：之前公告的文件不再是最新的
    /// （公告文件见 [`ControllerService::offer_files`]）
    ClipboardCleared {
        sid: u32,
    },
    /// 界面收到了第 `stream` 路画面的第 `seq` 帧（累积确认），见 [`SessionUi::packet`]
    Ack {
        sid: u32,
        seq: u32,
        #[serde(default)]
        stream: u8,
    },
    /// 断开会话（先松开所有按着的键）
    Disconnect {
        sid: u32,
    },
    /// 远程终端（见模块说明的"远程终端"）：开第 `term` 个终端（编号由界面分配，一个会话里不重复；不叫 `id`：
    /// 控制台的命令里 `id` 是请求的编号）。带着 `resume` 是接回断线前的那个
    TerminalOpen {
        sid: u32,
        term: u32,
        size: TermSize,
        #[serde(default)]
        resume: Option<TerminalResume>,
    },
    /// 终端的输入（键盘、粘贴），长的分几条发（最多 [`MAX_TERMINAL_INPUT`] 字节）
    TerminalInput {
        sid: u32,
        term: u32,
        data: String,
    },
    /// 终端的大小变了
    TerminalResize {
        sid: u32,
        term: u32,
        size: TermSize,
    },
    /// 界面显示了到 `offset` 为止的输出（累积：`TerminalOpened` 的 `offset` 加上之后每条输出的 `bytes`）
    TerminalAck {
        sid: u32,
        term: u32,
        offset: u64,
    },
    /// 关掉终端（结束里面的程序）
    TerminalClose {
        sid: u32,
        term: u32,
    },
}

/// 接回断线前的终端（[`Command::TerminalOpen`]）：`token` 是 [`SessionEvent::TerminalOpened`] 给的，
/// `offset` 是界面收到了哪里
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalResume {
    pub token: String,
    pub offset: u64,
}

/// 一次 [`Command::TerminalInput`] 最多这么多字节（粘贴太大的不发）
pub const MAX_TERMINAL_INPUT: usize = 1 << 20;

impl Command {
    /// 这个命令针对的会话
    pub fn sid(&self) -> u32 {
        match self {
            Command::Input { sid, .. }
            | Command::Settings { sid, .. }
            | Command::Keyframe { sid, .. }
            | Command::Display { sid, .. }
            | Command::Application { sid, .. }
            | Command::View { sid, .. }
            | Command::Audio { sid, .. }
            | Command::HostMute { sid, .. }
            | Command::ViewOnly { sid, .. }
            | Command::Mic { sid, .. }
            | Command::Camera { sid, .. }
            | Command::Annotate { sid, .. }
            | Command::Privacy { sid, .. }
            | Command::Extend { sid, .. }
            | Command::OrientExtension { sid, .. }
            | Command::PositionExtension { sid, .. }
            | Command::VirtualDisplay { sid, .. }
            | Command::VirtualLayout { sid, .. }
            | Command::Clipboard { sid, .. }
            | Command::ClipboardSync { sid, .. }
            | Command::ClipboardCleared { sid }
            | Command::Ack { sid, .. }
            | Command::Disconnect { sid }
            | Command::TerminalOpen { sid, .. }
            | Command::TerminalInput { sid, .. }
            | Command::TerminalResize { sid, .. }
            | Command::TerminalAck { sid, .. }
            | Command::TerminalClose { sid, .. } => *sid,
        }
    }
}

struct PendingEntry {
    tx: oneshot::Sender<Result<Vec<u8>, Problem>>,
    /// 正在等结果的界面：收到 `ConnectPending` 时通知它显示「等待审批」
    ui: Option<Arc<dyn SessionUi>>,
    /// 收到审批过期时间（epoch ms）时更新，`open_link` 据此延长等待
    deadline: watch::Sender<Option<u64>>,
}
type Pending = Arc<Mutex<HashMap<u32, PendingEntry>>>;

/// 等待 `ServerMsg::SessionReady` / `SessionClosed` 的会话状态。
/// 若服务器在 `ConnectResult` 之后立刻发来 `SessionReady`（早于 `open_link` 注册等待），
/// 先记在 `Arrived` 里，`open_link` 取走时直接使用。
enum ReadyWait {
    Waiting(oneshot::Sender<Result<(), Problem>>),
    Arrived(Result<(), Problem>),
}
type ReadyWaits = Arc<Mutex<HashMap<u64, ReadyWait>>>;

/// 怎样连这台被控端（除了控制码），开始时的画质和声音。界面保管这些，下次连时带上。
///
/// JSON 是 camelCase，三种界面一样：`connect` 命令是它的字段加上 `code`（和各自的通道需要的，例如网页版的 `ch`）
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectOptions {
    /// 本次连接的选路偏好。控制端和被控端都在收集候选之前检查仅中转。
    #[serde(default)]
    pub route: RoutePolicy,
    /// 重连凭证：之前连上这个控制码时得到的（[`SessionInfo::resume`]），第一次连接时为 `None`
    #[serde(default)]
    pub resume: Option<ResumeToken>,
    /// 之前记下的被控端公钥（[`SessionInfo::host_key`]，64 位十六进制）：只认它（见模块说明的"端到端加密"）
    #[serde(default)]
    pub host_key: Option<String>,
    /// 旧版配对码字段（v11 不使用，保留以兼容未迁移的界面）
    #[serde(default)]
    pub pairing: Option<String>,
    /// v11 请求的 Scope 名称列表；空表示请求全部 Scope，由控制面策略决定实际授权
    #[serde(default)]
    pub scopes: Vec<String>,
    /// 开始时的画质：在端到端握手里交给被控端，它一开始就按这个建编码器
    #[serde(default)]
    pub settings: QualitySettings,
    /// 开始时要不要声音（同上）
    #[serde(default)]
    pub audio: bool,
    /// 开始时看哪几个显示器（同上，见 [`Command::View`]）；空的是只看主显示器
    #[serde(default)]
    pub view: Vec<StreamView>,
    /// 开始时要不要防窥模式（见模块说明的"防窥模式"）：重连时带上界面现在的开关
    #[serde(default)]
    pub privacy: bool,
    /// 终端会话（见模块说明的"远程终端"）：不要画面和声音，只开终端
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub application: bool,
    /// 以仅观看开始桌面会话。
    #[serde(default)]
    pub view_only: bool,
    /// 独立扩展屏会话；首次连接和重连都在握手中传入像素尺寸。
    #[serde(default)]
    pub extension: Option<airhand_proto::intro::ExtensionResolution>,
    #[serde(default)]
    pub extension_position: Option<ExtensionPosition>,
}

#[derive(Clone)]
struct Live {
    conn: Connection,
    /// 连服务器的 endpoint：直连也从它发起（同一个 socket，见 [`crate::direct`]）
    endpoint: Endpoint,
    punch: direct::Punch,
    /// 被控端的通道、数据报按会话交给会话
    router: Arc<Router>,
    tx: mpsc::Sender<ClientMsg>,
    pending: Pending,
    ready: ReadyWaits,
    /// 一次粘贴经中转最多传多少（服务器在版本握手里说的，见 `airhand_proto::files`）
    file_limit: Option<u64>,
}

struct SessionHandle {
    tx: queue::Sender,
    terminal: bool,
    /// 服务器要求结束这个会话时通知会话任务（带明确的关闭原因）
    force: watch::Sender<Option<Problem>>,
    /// 大块通道（剪贴板）：编码好的消息
    bulk: mpsc::Sender<Bytes>,
    task: AbortHandle,
    /// 桌面版：是否同步剪贴板
    clipboard: Option<Arc<AtomicBool>>,
    /// 每一路画面的帧什么时候到的：确认时带上（见 [`session::Arrivals`]）
    arrivals: Arc<Mutex<Vec<session::Arrivals>>>,
    /// 画面确认（控制数据报）
    feedback: Arc<session::Feedback>,
    mic: Mic,
    camera: crate::camera::Feed,
    files: Files,
    /// 工具许可请求的回包（HostMsg::ToolResult）
    tool_pending: ToolPending,
    /// 本机刚公告了文件、对方还没放好时扣住的输入（见 [`ControllerService::command`] 的输入）
    held: Arc<Mutex<Option<VecDeque<ControllerMsg>>>>,
    /// 被控端剪贴板里最新的文件（网页版、Android 从这里取，见 [`ControllerService::remote_files`]）
    remote: Arc<Mutex<Option<RemoteOffer>>>,
}

/// 会话任务结束或被中止时注销两个映射（Drop 在 abort 时也会执行）
struct SessionCleanup {
    inner: Arc<Inner>,
    sid: u32,
    server_session_id: u64,
}

impl Drop for SessionCleanup {
    fn drop(&mut self) {
        self.inner.sessions.lock().unwrap().remove(&self.sid);
        let mut by_session = self.inner.by_session.lock().unwrap();
        if by_session.get(&self.server_session_id) == Some(&self.sid) {
            by_session.remove(&self.server_session_id);
        }
    }
}

/// 一个会话的麦克风
struct Mic {
    tx: mpsc::Sender<Bytes>,
    /// 界面打开了麦克风（[`Command::Mic`]）：关着的时候交过来的包不发
    on: AtomicBool,
}

struct Inner {
    /// 连接配置；用户令牌刷新后可在不断开现有会话的情况下替换，断线重连时使用新令牌
    cfg: Mutex<Arc<LinkConfig>>,
    /// 本机的身份（端到端握手里的静态密钥）：被控端据此认出配对过的控制端
    identity: Identity,
    rt: Handle,
    live: Mutex<Option<Live>>,
    sessions: Mutex<HashMap<u32, SessionHandle>>,
    /// 服务器会话 ID → 本地界面通道 `sid`（已建立的会话）
    by_session: Mutex<HashMap<u64, u32>>,
    next_req: AtomicU32,
    next_sid: AtomicU32,
    host_online: HostOnline,
    /// 与具体的信令连接无关。替换订阅不等待网络；掉线期间只保留最后一份。
    devices: watch::Sender<Option<DeviceWatch>>,
    /// 令牌刷新后唤醒正在退避等待的重连
    token_wake: Notify,
}

impl Inner {
    fn cfg(&self) -> Arc<LinkConfig> {
        self.cfg.lock().unwrap().clone()
    }
}

pub struct ControllerService {
    inner: Arc<Inner>,
    task: JoinHandle<()>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub sid: u32,
    pub code: String,
    pub host_name: String,
    pub host_os: String,
    /// 重连凭证：这个会话断了之后重连时交给 [`ControllerService::connect`]
    pub resume: ResumeToken,
    /// 被控端的公钥（64 位十六进制）：界面保存下来，之后连它时带上（[`ConnectOptions::host_key`]）
    pub host_key: String,
    /// 安全码（见模块说明的"端到端加密"）
    pub safety: String,
}

impl ControllerService {
    /// 在 `rt` 上启动服务：连接服务器并在掉线后自动重连，连接状态的变化通过 `report` 通知，
    /// 在等的被控端上线了通过 `host_online` 通知。`identity` 是本机的身份（平台保存，见模块说明的"端到端加密"）。
    /// 服务被 drop 时断开所有会话和连接。
    pub fn start(
        cfg: Arc<LinkConfig>,
        rt: Handle,
        report: Report,
        host_online: HostOnline,
        identity: Identity,
    ) -> Self {
        let inner = Arc::new(Inner {
            cfg: Mutex::new(cfg),
            identity,
            rt: rt.clone(),
            live: Mutex::default(),
            sessions: Mutex::default(),
            by_session: Mutex::default(),
            next_req: AtomicU32::new(0),
            next_sid: AtomicU32::new(0),
            host_online,
            devices: watch::Sender::new(None),
            token_wake: Notify::new(),
        });
        let task = rt.spawn(run(inner.clone(), report));
        Self { inner, task }
    }

    /// 更新控制端用户令牌（登录/刷新后）：只影响之后的连接与断线重连，现有会话不受影响。
    pub fn set_user_token(&self, token: Option<String>) {
        let mut slot = self.inner.cfg.lock().unwrap();
        let mut next = (**slot).clone();
        if next.user_token == token {
            return;
        }
        next.user_token = token;
        *slot = Arc::new(next);
        drop(slot);
        self.inner.token_wake.notify_one();
    }

    /// 替换本服务器上订阅的设备。与等待重连的会话无关；空列表取消订阅。
    /// 界面在服务器断开时清除快照，重连后的快照仍带着当前的 `generation`。
    pub fn watch_devices(
        &self,
        generation: u32,
        devices: Vec<[u8; 16]>,
        notify: impl Fn(&DevicePresence) + Send + Sync + 'static,
    ) -> Result<(), Problem> {
        if devices.len() > MAX_WATCHED_DEVICES {
            return Err(Problem::failed("too many watched devices"));
        }
        self.inner.devices.send_replace(Some(DeviceWatch {
            generation,
            devices,
            notify: Arc::new(notify),
        }));
        Ok(())
    }

    /// 连接目标设备（参数是设备 UUID `device_id`；v11 不再使用控制码）。
    /// `opts`：请求 scope、开始时的画质和声音（见 [`ConnectOptions`]）
    pub async fn connect(
        &self,
        code: &str,
        opts: ConnectOptions,
        ui: Arc<dyn SessionUi>,
        frontend: Frontend,
    ) -> Result<SessionInfo, Problem> {
        let target = parse_uuid(code).ok_or(Problem::InvalidCode)?;
        let scopes = if opts.scopes.is_empty() {
            airhand_proto::access::ALL_SCOPES
        } else {
            parse_scope_names(&opts.scopes).map_err(Problem::failed)?
        };
        let cfg = self.inner.cfg();
        let mut intro = secure::controller_intro(
            &cfg.name,
            &cfg.os,
            opts.settings,
            opts.audio,
            opts.view,
            opts.privacy && !opts.view_only && opts.extension.is_none(),
        );
        intro.route = (opts.route != RoutePolicy::Auto).then_some(opts.route);
        intro.mode = match (
            opts.terminal,
            opts.application,
            opts.view_only,
            opts.extension,
        ) {
            (false, false, false, None) => SessionMode::Desktop,
            (true, false, false, None) => SessionMode::Terminal,
            (false, true, false, None) => SessionMode::Application,
            (false, false, true, None) => SessionMode::ViewOnly,
            (false, false, false, Some(size)) => {
                if !size.valid() {
                    return Err(Problem::failed("invalid extension resolution"));
                }
                intro.extension_position = opts.extension_position;
                SessionMode::Extension(size)
            }
            _ => return Err(Problem::failed("conflicting session modes")),
        };
        let (live, grant, link, force_relay) = self
            .open_link(target, scopes, &intro, Some(ui.clone()))
            .await?;
        self.start_session(
            target, live, grant, link, ui, frontend, intro.mode, opts.route, force_relay,
        )
    }

    /// 只连已配对的设备一次。不建可重连的会话，不接入剪贴板；断线时不能推断成功，也不能重发。
    pub async fn device_action(
        &self,
        code: &str,
        host_key: &str,
        resume: Option<ResumeToken>,
        action: DeviceAction,
    ) -> Result<DeviceActionStatus, Problem> {
        let target = parse_uuid(code).ok_or(Problem::InvalidCode)?;
        let _ = host_key;
        let cfg = self.inner.cfg();
        let mut intro = secure::controller_intro(
            &cfg.name,
            &cfg.os,
            QualitySettings::default(),
            false,
            Vec::new(),
            false,
        );
        intro.mode = SessionMode::DeviceAction(action);
        let _ = resume;
        tokio::time::timeout(Duration::from_secs(20), async {
            let (_, _, mut link, _) = self
                .open_link(target, airhand_proto::access::ALL_SCOPES, &intro, None)
                .await?;
            match link.receiver.recv().await {
                Ok(FromHost::Control(HostMsg::DeviceAction(status))) => Ok(status),
                Ok(FromHost::Control(HostMsg::Bye(reason))) => Err(reason.into()),
                _ => Err(Problem::HostEnded),
            }
        })
        .await
        .unwrap_or(Err(Problem::HostUnresponsive))
    }

    /// v11：请求控制面授权（返回 GrantTicket），等待被控端接受（SessionReady），再在控制通道发 ControllerIntro。
    async fn open_link(
        &self,
        target: [u8; 16],
        requested_scopes: u64,
        intro: &ControllerIntro,
        ui: Option<Arc<dyn SessionUi>>,
    ) -> Result<(Live, SessionGrant, Established, bool), Problem> {
        let live = self
            .inner
            .live
            .lock()
            .unwrap()
            .clone()
            .ok_or(Problem::NotConnected)?;
        let cfg = self.inner.cfg();
        let grant_pubkey = cfg
            .grant_public_key
            .ok_or_else(|| Problem::failed("missing GrantTicket verification key"))?;
        let req_id = self.inner.next_req.fetch_add(1, Ordering::Relaxed);
        let epoch_ms = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        };
        let (otx, mut orx) = oneshot::channel::<Result<Vec<u8>, Problem>>();
        let (deadline_tx, mut deadline_rx) = watch::channel::<Option<u64>>(None);
        let ui_for_consent = ui.clone();
        {
            let mut pending = live.pending.lock().unwrap();
            if pending.len() >= 64 {
                return Err(Problem::failed("too many pending connections"));
            }
            pending.insert(
                req_id,
                PendingEntry {
                    tx: otx,
                    ui,
                    deadline: deadline_tx,
                },
            );
        }
        struct RequestGuard(Pending, u32);
        impl Drop for RequestGuard {
            fn drop(&mut self) {
                self.0.lock().unwrap().remove(&self.1);
            }
        }
        let _request = RequestGuard(live.pending.clone(), req_id);
        live.tx
            .try_send(ClientMsg::Connect {
                req_id,
                target_device_id: target,
                requested_scopes,
            })
            .map_err(|_| server_gone())?;
        // 先等 10 秒；若服务器回 `ConnectPending`（等待管理员审批/主机同意），
        // 按审批到期时间（再加 5 秒余量）延长等待，避免审批稍慢就超时。
        let mut deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut deadline_open = true;
        let ticket_bytes = loop {
            tokio::select! {
                r = &mut orx => match r {
                    Ok(Ok(bytes)) => break bytes,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err(server_gone()),
                },
                changed = deadline_rx.changed(), if deadline_open => {
                    if changed.is_err() {
                        deadline_open = false;
                    } else if let Some(exp) = *deadline_rx.borrow() {
                        let left = exp.saturating_sub(epoch_ms()).max(1_000) + 5_000;
                        let next = tokio::time::Instant::now() + Duration::from_millis(left);
                        if next > deadline {
                            deadline = next;
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    live.pending.lock().unwrap().remove(&req_id);
                    return Err(Problem::ServerTimeout);
                }
            }
        };
        let now_ms = epoch_ms();
        let claims = secure::verify_grant(&ticket_bytes, &grant_pubkey, now_ms)
            .map_err(|e| Problem::failed(format!("invalid GrantTicket: {e:#}")))?;
        if claims.target_device_id != target {
            return Err(Problem::failed("GrantTicket target does not match the requested device"));
        }
        if cfg.device_id != [0; 16] && claims.controller_device_id != cfg.device_id {
            return Err(Problem::failed("GrantTicket controller does not match this device"));
        }
        if claims.flags & airhand_proto::access::GRANT_FLAG_HOST_CONSENT != 0
            && let Some(ui) = &ui_for_consent
        {
            ui.host_consent_pending();
        }
        let session_id = claims.session_id;
        let rrx: Option<oneshot::Receiver<Result<(), Problem>>> = {
            let mut ready = live.ready.lock().unwrap();
            match ready.remove(&session_id) {
                Some(ReadyWait::Arrived(res)) => {
                    res?;
                    None
                }
                _ => {
                    let (rtx, rrx) = oneshot::channel();
                    ready.insert(session_id, ReadyWait::Waiting(rtx));
                    Some(rrx)
                }
            }
        };
        if let Some(rrx) = rrx {
            // 等待被控端接受（SessionReady）：至少 15 秒，最长等到 GrantTicket 的连接截止时间（上限 10 分钟）
            let wait_ms = claims
                .connect_deadline_ms
                .saturating_sub(epoch_ms())
                .max(15_000)
                .min(600_000);
            match tokio::time::timeout(Duration::from_millis(wait_ms), rrx).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => return Err(e),
                Ok(Err(_)) => return Err(server_gone()),
                Err(_) => {
                    live.ready.lock().unwrap().remove(&session_id);
                    return Err(Problem::ServerTimeout);
                }
            }
        }
        let initiator = secure::initiator_from_grant(intro.clone(), &target, &claims.grant_id);
        let link = establish(&live.router, &live.conn, session_id, initiator)
            .await
            .map_err(|e| Problem::from_error(e, Problem::failed))?;
        let force_relay =
            claims.flags & airhand_proto::access::GRANT_FLAG_FORCE_RELAY != 0;
        let grant = SessionGrant {
            session_id,
            host_name: String::new(),
            host_os: String::new(),
            resume: claims.grant_id,
            observed: live.endpoint.local_addr().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
        };
        Ok((live, grant, link, force_relay))
    }

    #[allow(clippy::too_many_arguments)]
    fn start_session(
        &self,
        target: [u8; 16],
        live: Live,
        grant: SessionGrant,
        link: Established,
        ui: Arc<dyn SessionUi>,
        frontend: Frontend,
        session_mode: SessionMode,
        policy: RoutePolicy,
        force_relay: bool,
    ) -> Result<SessionInfo, Problem> {
        let policy = if force_relay { RoutePolicy::RelayOnly } else { policy };
        let (peer, safety) = (link.peer, link.safety.clone());
        let arrivals = Arc::new(Mutex::new(session::arrivals()));

        let sid = self.inner.next_sid.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = queue::channel();
        let tool_pending: ToolPending = Arc::new(Mutex::new(HashMap::new()));
        let (bulk_tx, bulk_rx) = mpsc::channel(BULK_QUEUE);
        let (mic_tx, mic_rx) = mpsc::channel(MIC_QUEUE);
        let camera = crate::camera::Feed::new();
        let mic = Mic {
            tx: mic_tx,
            on: AtomicBool::new(false),
        };
        let (file_keys, file_streams) = link.files;
        let (files, files_task) = Files::start(
            grant.session_id,
            link.paths.clone(),
            file_keys,
            live.file_limit,
            ControllerPeer(Mutex::new(Some((tx.clone(), bulk_tx.clone())))),
            file_streams,
        );
        let terminal = session_mode == SessionMode::Terminal;
        let view_only = session_mode == SessionMode::ViewOnly;
        tx.set_view_only(view_only);
        files.set_paused(view_only);
        let remote: Arc<Mutex<Option<RemoteOffer>>> = Arc::default();
        // Ping、画面确认：控制数据报，中转上发、直连通着时直连上也发
        let feedback = Arc::new(session::Feedback::new(link.datagrams));
        // 直连：等被控端发来候选地址
        let (offers_tx, offers) = mpsc::channel(4);
        let answer = tx.clone();
        let diagnostics = direct::controller::Diagnostics::new(policy);
        let direct_cert = match direct::tls::Cert::from_link(&self.inner.cfg()) {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("direct path certificate unavailable: {e:#}");
                None
            }
        };
        let direct = direct::controller::run(direct::controller::Session {
            diagnostics: diagnostics.clone(),
            endpoint: live.endpoint.clone(),
            punch: live.punch.clone(),
            session_id: grant.session_id,
            observed: grant.observed,
            paths: link.paths.clone(),
            feed: link.feed,
            offers,
            answer: Box::new(move |offer| {
                let _ = answer.send(ControllerMsg::Direct(offer));
            }),
            cert: direct_cert,
            grant_id: grant.resume,
            peer_device_id: Some(target),
        });
        let (mode, clipboard) = match frontend {
            Frontend::Desktop { clipboard, sync } => {
                let enabled = Arc::new(AtomicBool::new(sync));
                let mode = session::Mode::Desktop {
                    clip: Arc::new(Mutex::new(clipboard)),
                    enabled: enabled.clone(),
                };
                (mode, Some(enabled))
            }
            Frontend::Browser => (session::Mode::Browser, None),
        };
        let (force_tx, force_rx) = watch::channel::<Option<Problem>>(None);
        let server_session_id = grant.session_id;
        let io = session::SessionIo {
            control: link.control,
            bulk: (link.bulk.0, bulk_rx, link.bulk.1),
            bulk_tx: bulk_tx.clone(),
            recv: link.receiver,
            ui,
            mode,
            arrivals: arrivals.clone(),
            feedback: feedback.clone(),
            paths: link.paths,
            direct: session::Direct {
                diagnostics,
                offers: offers_tx,
                task: Box::pin(direct),
            },
            mic: (grant.session_id, mic_rx, link.mic),
            camera: (camera.clone(), link.camera),
            files: (files.clone(), files_task),
            remote: remote.clone(),
            tool_pending: tool_pending.clone(),
            forced_close: force_rx,
        };
        let registration = link.registration;
        let inner = self.inner.clone();
        let tx2 = tx.clone();
        // Hold the registry lock until insertion; a fast EOF must not remove a
        // not-yet-inserted entry and leave a dead handle behind.
        let mut sessions = self.inner.sessions.lock().unwrap();
        self.inner.by_session.lock().unwrap().insert(server_session_id, sid);
        let handle = self.inner.rt.spawn(async move {
            // 会话结束或者被中止时随之注销
            let _registration = registration;
            let inner = inner.clone();
            let _cleanup = SessionCleanup {
                inner: inner.clone(),
                sid,
                server_session_id,
            };
            session::run(sid, io, tx2, rx).await;
        });
        sessions.insert(
            sid,
            SessionHandle {
                tx,
                terminal,
                force: force_tx,
                bulk: bulk_tx,
                task: handle.abort_handle(),
                clipboard,
                arrivals,
                feedback,
                mic,
                camera,
                files,
                tool_pending,
                held: Arc::default(),
                remote,
            },
        );
        let code = format_uuid(&target);
        info!(sid, %code, host = %grant.host_name, %safety, "session established");
        Ok(SessionInfo {
            sid,
            code,
            host_name: grant.host_name,
            host_os: grant.host_os,
            resume: grant.resume,
            host_key: secure::hex(&peer),
            safety,
        })
    }

    /// 执行界面的命令
    pub fn command(&self, cmd: Command) -> Result<(), Problem> {
        let msg = match cmd {
            Command::Input { sid, events } => return self.input(sid, queue::input(events)),
            Command::Settings { sid, settings } => {
                (sid, ControllerMsg::Settings(settings.sanitized()))
            }
            Command::Keyframe { sid, stream } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                // 没有这一路（界面的毛病）：不要
                let Some(after) = s
                    .arrivals
                    .lock()
                    .unwrap()
                    .get(stream as usize)
                    .map(|a| a.last())
                else {
                    return Ok(());
                };
                return s.tx.send(ControllerMsg::RequestKeyframe { after, stream });
            }
            Command::Display { sid, index } => (sid, ControllerMsg::SelectDisplay { index }),
            Command::Application { sid, window, size } => {
                (sid, ControllerMsg::Application { id: window, size })
            }
            Command::View { sid, mut streams } => {
                streams.truncate(airhand_proto::MAX_STREAMS as usize);
                (sid, ControllerMsg::View { streams })
            }
            Command::Audio { sid, enabled } => (sid, ControllerMsg::Audio { enabled }),
            Command::HostMute { sid, on } => (sid, ControllerMsg::HostMute { on }),
            Command::Annotate {
                sid,
                generation,
                action,
            } => {
                if generation == 0 || !action.valid() {
                    return Ok(());
                }
                (sid, ControllerMsg::Annotate { generation, action })
            }
            Command::ViewOnly { sid, on } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                // 切入立即停止，切出必须等被控端确认。
                if on {
                    s.tx.set_view_only(true);
                    s.files.set_paused(true);
                    s.mic.on.store(false, Ordering::Relaxed);
                    s.camera.request(0);
                }
                return s.tx.send(ControllerMsg::ViewOnly { on });
            }
            Command::Privacy { sid, on } => (sid, ControllerMsg::Privacy { on }),
            Command::Extend { sid, on } => (sid, ControllerMsg::Extend { on }),
            Command::OrientExtension { sid, landscape } => {
                (sid, ControllerMsg::OrientExtension { landscape })
            }
            Command::PositionExtension { sid, position } => {
                (sid, ControllerMsg::PositionExtension(position))
            }
            Command::VirtualDisplay { sid, settings } => {
                (sid, ControllerMsg::VirtualDisplay(settings))
            }
            Command::VirtualLayout { sid, monitors } => {
                if !airhand_proto::session::valid_virtual_layout(&monitors) {
                    return Ok(());
                }
                (sid, ControllerMsg::VirtualLayout(monitors))
            }
            Command::Mic { sid, enabled } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                s.mic.on.store(enabled, Ordering::Relaxed);
                return s.tx.send(ControllerMsg::Mic { enabled });
            }
            Command::Camera { sid, generation } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                if s.tx.view_only() || s.terminal {
                    return Ok(());
                }
                s.camera.request(generation);
                return s.tx.send(ControllerMsg::Camera { generation });
            }
            Command::Clipboard { sid, text } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                if s.tx.view_only() {
                    return Ok(());
                }
                // 文字取代之前公告的文件
                s.files.withdraw();
                send_clipboard(&s.bulk, text);
                return Ok(());
            }
            Command::ClipboardSync { sid, enabled } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                // 网页版、Android 没有这个开关：剪贴板由界面自己决定发不发
                if let Some(c) = &s.clipboard {
                    c.store(enabled, Ordering::Relaxed);
                    if !enabled {
                        // 不让正在取回的图片在关闭同步之后才写进本机剪贴板。
                        s.files.remote_cleared();
                    }
                }
                return Ok(());
            }
            Command::ClipboardCleared { sid } => {
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                s.files.withdraw();
                return Ok(());
            }
            Command::Ack { sid, seq, stream } => return self.ack(sid, stream, seq),
            Command::Disconnect { sid } => {
                self.disconnect(sid);
                return Ok(());
            }
            Command::TerminalOpen {
                sid,
                term: id,
                size,
                resume,
            } => {
                let resume = match resume {
                    None => None,
                    Some(r) => Some(Resume {
                        token: secure::unhex(&r.token)
                            .ok_or_else(|| Problem::failed("invalid terminal token"))?,
                        offset: r.offset,
                    }),
                };
                let size = size.sanitized();
                (sid, terminal(TermRequest::Open { id, size, resume }))
            }
            Command::TerminalInput {
                sid,
                term: id,
                data,
            } => {
                if data.len() > MAX_TERMINAL_INPUT {
                    return Err(Problem::failed("the terminal input is too large"));
                }
                let sessions = self.inner.sessions.lock().unwrap();
                let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
                for chunk in data.as_bytes().chunks(MAX_INPUT) {
                    let data = chunk.to_vec();
                    s.tx.send(terminal(TermRequest::Input { id, data }))?;
                }
                return Ok(());
            }
            Command::TerminalResize {
                sid,
                term: id,
                size,
            } => {
                let size = size.sanitized();
                (sid, terminal(TermRequest::Resize { id, size }))
            }
            Command::TerminalAck {
                sid,
                term: id,
                offset,
            } => (sid, terminal(TermRequest::Ack { id, offset })),
            Command::TerminalClose { sid, term: id } => (sid, terminal(TermRequest::Close { id })),
        };
        self.send(msg.0, msg.1)
    }

    fn send(&self, sid: u32, msg: ControllerMsg) -> Result<(), Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        s.tx.send(msg)
    }

    /// 一批输入。本机刚公告了文件、被控端还没放好时（最多 [`HOLD_INPUT`]）先扣住，之后的输入也排在后面：
    /// 公告走大块通道、输入走控制通道，刚复制完就在远端按粘贴的话，粘贴键不能赶在公告前面
    /// （见 `airhand_proto::files` 的"公告"）
    fn input(&self, sid: u32, msg: ControllerMsg) -> Result<(), Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        let mut held = s.held.lock().unwrap();
        if let Some(q) = held.as_mut() {
            q.push_back(msg);
            return Ok(());
        }
        if !s.files.awaiting_ready() {
            drop(held);
            return s.tx.send(msg);
        }
        *held = Some(VecDeque::from([msg]));
        let (files, held, tx) = (s.files.clone(), s.held.clone(), s.tx.clone());
        self.inner.rt.spawn(async move {
            if !files.await_ready(HOLD_INPUT).await {
                debug!(
                    "the host didn't confirm the clipboard files in time, sending the input anyway"
                );
            }
            // 按顺序发出去；发的时候又来了的也排在后面一起发，空了才不再扣
            loop {
                let next = {
                    let mut held = held.lock().unwrap();
                    match held.as_mut().and_then(VecDeque::pop_front) {
                        Some(m) => m,
                        None => {
                            *held = None;
                            break;
                        }
                    }
                };
                if tx.send(next).is_err() {
                    held.lock().unwrap().take();
                    break;
                }
            }
        });
        Ok(())
    }

    /// 界面这边复制了文件（由 `provider` 读）：公告给被控端，它粘贴时才来取。
    pub fn offer_files(&self, sid: u32, provider: Arc<dyn Provider>) -> Result<(), Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        s.files.offer(provider);
        Ok(())
    }

    /// 被控端剪贴板里最新的文件（网页版、Android：界面收到 [`SessionEvent::ClipboardFiles`] 之后从这里取）。
    /// 编号不是 `clip` 的（已经被新的取代了）不给
    pub fn remote_files(&self, sid: u32, clip: u32) -> Result<RemoteOffer, Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        let offer = s.remote.lock().unwrap().clone();
        offer
            .filter(|o| o.clip() == clip)
            .ok_or_else(|| Problem::failed("these clipboard files are no longer available"))
    }

    /// 界面收到了第 `stream` 路的这一帧（[`Command::Ack`]；Android 每帧走一次 JNI，不经过 JSON）。确认是累积的，
    /// 带着这一帧开始从网络上到达的时刻，发成控制数据报（见 `ControllerDatagram::Ack`）
    pub fn ack(&self, sid: u32, stream: u8, seq: u32) -> Result<(), Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        let arrived = s
            .arrivals
            .lock()
            .unwrap()
            .get_mut(stream as usize)
            .and_then(|a| a.take(seq));
        let Some(arrived) = arrived else {
            // 不是这个会话交出去的帧（界面的毛病），或者已经确认过了：确认是累积的，不用再发
            debug!(
                sid,
                stream, seq, "ignoring an acknowledgement for an unknown frame"
            );
            return Ok(());
        };
        s.feedback.ack(stream, seq, arrived);
        Ok(())
    }

    /// 界面采集、编码好的一个麦克风声音包（`airhand_proto::media` 格式：头 + Opus 包，见模块说明的"麦克风"）。
    /// 麦克风没打开、包不对、网络跟不上（排满了）时丢掉。
    pub fn mic(&self, sid: u32, packet: Bytes) -> Result<(), Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        if s.tx.view_only() || !s.mic.on.load(Ordering::Relaxed) {
            return Ok(());
        }
        if packet.len() > media::MAX_AUDIO_PACKET || media::AudioHeader::decode(&packet).is_none() {
            debug!(
                sid,
                len = packet.len(),
                "ignoring a malformed microphone packet"
            );
            return Ok(());
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = s.mic.tx.try_send(packet) {
            debug!(sid, "the microphone queue is full, dropping a packet");
        }
        Ok(())
    }

    /// 不允许持有旧会话或旧开关代号的采集回调继续送图。
    pub fn camera(&self, sid: u32, generation: u32, jpeg: Bytes) {
        if let Some(s) = self.inner.sessions.lock().unwrap().get(&sid)
            && !s.tx.view_only()
        {
            s.camera.push(generation, jpeg);
        }
    }

    /// Agent 工具执行前向被控端申请并校验 PermitToken（经中继 `PermitRequest` → 控制面签发）。
    /// `scope` 是 `airhand_proto::access::scope_index` 的位序号。
    pub async fn authorize_tool(
        &self,
        sid: u32,
        tool: &str,
        scope: u32,
        args_digest: [u8; 32],
    ) -> Result<(), Problem> {
        let (req_id, pending, rx) = {
            let sessions = self.inner.sessions.lock().unwrap();
            let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
            let req_id = self.inner.next_req.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let (tx, rx) = oneshot::channel();
            s.tool_pending.lock().unwrap().insert(req_id, tx);
            let msg = ControllerMsg::ToolPermit {
                req_id,
                tool: tool.to_string(),
                scope,
                args_digest,
            };
            if let Err(e) = s.tx.send(msg) {
                s.tool_pending.lock().unwrap().remove(&req_id);
                return Err(e);
            }
            (req_id, s.tool_pending.clone(), rx)
        };
        match tokio::time::timeout(Duration::from_secs(125), rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(Problem::failed(format!("tool permit denied: {e}"))),
            Ok(Err(_)) => Err(Problem::failed("tool permit request cancelled")),
            Err(_) => {
                pending.lock().unwrap().remove(&req_id);
                Err(Problem::failed("tool permit request timed out"))
            }
        }
    }

    /// 工具调用结束，通知被控端释放该 scope 的活动许可。
    pub fn release_tool(&self, sid: u32, scope: u32) -> Result<(), Problem> {
        let sessions = self.inner.sessions.lock().unwrap();
        let s = sessions.get(&sid).ok_or(Problem::NoSession)?;
        s.tx.send(ControllerMsg::ToolRelease { scope })
    }

    /// 断开会话（[`Command::Disconnect`]）
    pub fn disconnect(&self, sid: u32) {
        if let Some(s) = self.inner.sessions.lock().unwrap().remove(&sid) {
            // 关掉终端标签后马上再开，不必等旧连接超时才能看到它。意外断线由被控端的 Drop 兜底。
            let _ = s.tx.send(if s.terminal {
                terminal(TermRequest::DetachAll)
            } else {
                queue::input(vec![InputEvent::ReleaseAll])
            });
            // 给写任务一点时间把最后的请求发出去
            let task = s.task;
            self.inner.rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                task.abort();
            });
        }
    }
}

/// 把剪贴板文本排进大块通道（见 [`Command::Clipboard`]）。太大的、空的不发；前面还排着好几次没发完时丢掉这一次
fn send_clipboard(bulk: &mpsc::Sender<Bytes>, text: String) {
    if text.is_empty() || text.len() > MAX_CLIPBOARD_TEXT {
        return;
    }
    let msg = framing::encode_with_spare(&ControllerMsg::Clipboard { text }, SEAL_OVERHEAD);
    if let Err(mpsc::error::TrySendError::Full(_)) = bulk.try_send(Bytes::from(msg)) {
        warn!("the clipboard lane is busy (slow network), dropped this clipboard update");
    }
}

/// 远程终端的一条请求
fn terminal(r: TermRequest) -> ControllerMsg {
    ControllerMsg::Terminal(Some(r))
}

/// 等待连接结果时与服务器的连接断了
fn server_gone() -> Problem {
    Problem::ServerLost {
        detail: "the connection closed while waiting for the answer".into(),
    }
}

impl Drop for ControllerService {
    fn drop(&mut self) {
        for (_, s) in self.inner.sessions.lock().unwrap().drain() {
            s.task.abort();
        }
        self.task.abort();
    }
}

async fn run(inner: Arc<Inner>, report: Report) {
    let mut reconnect = Reconnect::new(report.clone());
    loop {
        reconnect.begin();
        // 控制端不会主动要求重连：控制流正常结束也算掉线
        let result = connect_once(&inner, &report)
            .await
            .and_then(|()| Err(anyhow!("the server closed the control stream")));
        let live = inner.live.lock().unwrap().take();
        if let Some(live) = live {
            // 让所有等待中的连接请求立即失败
            live.pending.lock().unwrap().clear();
            live.ready.lock().unwrap().clear();
        }
        let mut woke = false;
        {
            let wait = reconnect.end("controller", result);
            tokio::pin!(wait);
            tokio::select! {
                _ = &mut wait => {}
                _ = inner.token_wake.notified() => woke = true,
            }
        }
        if woke {
            // 令牌刷新了：不等退避，马上用新令牌重连
            reconnect.reset_delay();
        }
    }
}

async fn connect_once(inner: &Arc<Inner>, report: &Report) -> Result<()> {
    // v11 控制端的第一条信令消息必须是 Authenticate（设备绑定的用户 JWT）。
    // 取快照：重连期间令牌刷新不会影响这一次握手。
    let cfg = inner.cfg();
    let authenticate = ClientMsg::Authenticate {
        user_token: cfg.user_token.clone().unwrap_or_default(),
    };
    let sig = net::connect_signal(&cfg, Role::Controller, Some(&authenticate)).await?;
    let (tx, mut rx) = mpsc::channel::<ClientMsg>(64);
    let pending: Pending = Arc::default();
    let ready: ReadyWaits = Arc::default();
    // 被控端的通道、数据报按会话 ID 交给会话（见模块说明的"通道和数据报"）
    let (router, _router): (_, OwnedTask<()>) = Router::start(&sig.conn);
    *inner.live.lock().unwrap() = Some(Live {
        conn: sig.conn.clone(),
        endpoint: sig.endpoint.clone(),
        punch: sig.punch.clone(),
        router,
        tx,
        pending: pending.clone(),
        ready: ready.clone(),
        file_limit: sig.file_limit,
    });
    report(ServerState::Connected);
    info!("controller connected to the server");

    let mut send = sig.send;
    let mut recv = sig.recv;
    let mut devices = inner.devices.subscribe();
    // subscribe 把现值视为已读；新连接必须重发已有的非空订阅。
    if devices
        .borrow()
        .as_ref()
        .is_some_and(|w| !w.devices.is_empty())
    {
        devices.mark_changed();
    }
    let inner = inner.clone();
    let writer = async move {
        loop {
            let m = tokio::select! {
                m = rx.recv() => match m {
                    Some(m) => m,
                    None => break,
                },
                Ok(()) = devices.changed() => {
                    let current = devices.borrow_and_update();
                    let Some(w) = current.as_ref() else { continue };
                    ClientMsg::WatchDevices { generation: w.generation, device_ids: w.devices.clone() }
                }
            };
            write_msg(&mut send, &m).await?;
        }
        anyhow::Ok(())
    };
    let reader = async move {
        let mut buf = Vec::new();
        while let Some(m) = read_msg::<_, ServerMsg>(&mut recv, MAX_SIGNAL_MSG, &mut buf).await? {
            match m {
                ServerMsg::ConnectResult {
                    req_id,
                    grant,
                    error,
                } => {
                    if let Some(entry) = pending.lock().unwrap().remove(&req_id) {
                        let _ = entry.tx.send(connect_outcome(grant, error).map_err(Problem::from));
                    }
                }
                ServerMsg::ConnectPending {
                    req_id,
                    approval_id,
                    expires_at_ms,
                } => {
                    info!(req_id, ?approval_id, expires_at_ms, "connection is waiting for approval");
                    let entry = {
                        let pending = pending.lock().unwrap();
                        pending.get(&req_id).map(|e| (e.ui.clone(), e.deadline.clone()))
                    };
                    if let Some((ui, deadline)) = entry {
                        let _ = deadline.send(Some(expires_at_ms));
                        if let Some(ui) = ui {
                            ui.connect_pending(&approval_id, expires_at_ms);
                        }
                    }
                }
                ServerMsg::SessionReady { session_id } => {
                    let mut waiting = ready.lock().unwrap();
                    match waiting.remove(&session_id) {
                        Some(ReadyWait::Waiting(tx)) => {
                            let _ = tx.send(Ok(()));
                        }
                        Some(ReadyWait::Arrived(_)) => {}
                        None => {
                            waiting.insert(session_id, ReadyWait::Arrived(Ok(())));
                        }
                    }
                }
                ServerMsg::SessionClosed {
                    session_id,
                    reason,
                } => {
                    let problem = ready_result_from_close(reason);
                    let waiter = ready.lock().unwrap().remove(&session_id);
                    match waiter {
                        Some(ReadyWait::Waiting(tx)) => {
                            let _ = tx.send(Err(problem));
                        }
                        Some(ReadyWait::Arrived(_)) => {}
                        None => {
                            // 已建立的会话：把明确的关闭原因发给会话任务，让它通知界面
                            let sid = inner.by_session.lock().unwrap().get(&session_id).copied();
                            let mut delivered = false;
                            if let Some(sid) = sid
                                && let Some(handle) = inner.sessions.lock().unwrap().get(&sid)
                            {
                                let _ = handle.force.send(Some(problem.clone()));
                                delivered = true;
                            }
                            if delivered {
                                info!(session_id, ?reason, "active session closed by the server");
                            } else {
                                debug!(session_id, ?reason, "session closed by the server");
                                ready
                                    .lock()
                                    .unwrap()
                                    .insert(session_id, ReadyWait::Arrived(Err(problem)));
                            }
                        }
                    }
                }
                ServerMsg::HostOnline { target_device_id } => {
                    info!(device = ?target_device_id, "a host we were waiting for is back");
                    (inner.host_online)(target_device_id);
                }
                ServerMsg::DevicePresence(snapshot) => {
                    let notify = inner
                        .devices
                        .borrow()
                        .as_ref()
                        .filter(|w| w.generation == snapshot.generation)
                        .map(|w| w.notify.clone());
                    if let Some(notify) = notify {
                        notify(&snapshot);
                    }
                }
                other => warn!("ignoring server message: {other:?}"),
            }
        }
        anyhow::Ok(())
    };
    tokio::select! {
        r = reader => r,
        r = writer => r,
        e = sig.conn.closed() => Err(anyhow!(e)),
    }
}
