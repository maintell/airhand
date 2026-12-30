//! 被控端的端到端身份和授权（协议见 `airhand_proto::intro`）：本机的身份密钥、配对码、配对过的控制端。
//!
//! * 都保存在 config.toml 里（`[host]`、`[[paired]]`，见 [`crate::config`]），身份密钥和配对码加密保存；
//! * 配对的规则（没配对过的都要配对码、连错几次暂停、换码之后旧握手作废）和 Android 共用，在
//!   [`airhand_link::host::pairing`]；这里只管保存到哪里、托盘里显示什么；
//! * 更换控制码时配对码也换一个、配对过的控制端全部忘掉（见 [`DesktopGate::reset`]）。

use std::sync::{Arc, LazyLock};
use tokio::sync::watch;

use airhand_link::host::{Admitted, Gate, Pairing, PairingState, PairingStore};
use airhand_link::secure::{Identity, PairingAttempt, hex};
use airhand_proto::intro::PublicKey;
use tracing::{info, warn};

use crate::config;
use crate::status::StatusHub;

static VIEW_ONLY: LazyLock<watch::Sender<bool>> =
    LazyLock::new(|| watch::Sender::new(config::settings().host_view_only));

pub struct DesktopGate {
    identity: Identity,
    pairing: Pairing,
    hub: StatusHub,
}

/// 配对状态写进 config.toml，托盘里显示配对码、暂停了没有、配对过几个
struct ConfigStore(StatusHub);

impl PairingStore for ConfigStore {
    fn changed(&self, state: &PairingState) {
        if let Err(e) = config::save_pairing_state(state) {
            warn!("can't save the pairing state: {e:#}");
        }
        publish(&self.0, state);
    }
}

fn publish(hub: &StatusHub, state: &PairingState) {
    let pairing = Some(state.code.clone());
    let (locked, paired) = (state.locked, state.paired.len());
    hub.send_if_modified(|s| {
        let changed =
            s.host.pairing != pairing || s.host.pairing_locked != locked || s.host.paired != paired;
        s.host.pairing = pairing;
        s.host.pairing_locked = locked;
        s.host.paired = paired;
        changed
    });
}

impl DesktopGate {
    /// 读出 config.toml 里的身份、配对码、配对过的控制端；没有的生成并保存（写不进去的只在这次运行里有效）
    pub fn load(hub: StatusHub) -> Arc<Self> {
        hub.send_modify(|s| s.host.view_only = Some(*VIEW_ONLY.borrow()));
        let saved = config::host_security();
        let identity = match saved.key {
            Some(k) => Identity::from_private(k),
            None => {
                let id = Identity::generate();
                if let Err(e) = config::save_host_key(id.private()) {
                    warn!(
                        "can't save this computer's identity ({e:#}); controllers will see a new one after a restart"
                    );
                }
                info!(key = %hex(id.public()), "created this computer's end-to-end identity");
                id
            }
        };
        let pairing = Pairing::new(Some(saved.pairing), ConfigStore(hub.clone()));
        let state = pairing.state();
        info!(key = %hex(identity.public()), paired = state.paired.len(), "host identity loaded");
        publish(&hub, &state);
        Arc::new(Self {
            identity,
            pairing,
            hub,
        })
    }

    /// 本机用户换一个配对码（托盘菜单）：暂停的配对也随之恢复。配对过的控制端不受影响
    pub fn new_pairing_code(&self) {
        self.pairing.new_code();
    }

    /// 忘掉所有配对过的控制端（托盘菜单）：它们下次要重新输入配对码
    pub fn forget_paired(&self) {
        self.pairing.forget();
    }

    /// 更换控制码：配对码也换一个，配对过的控制端全部忘掉
    pub fn reset(&self) {
        self.pairing.reset();
    }

    pub fn set_view_only(&self, on: bool) {
        match config::save_host_view_only(on) {
            Ok(()) => {
                VIEW_ONLY.send_replace(on);
                if on {
                    // 也结束断线后保留、没有活动会话的终端。
                    super::terminal::kill_all();
                }
            }
            Err(e) => warn!("can't change view-only access: {e:#}"),
        }
        self.hub
            .send_modify(|s| s.host.view_only = Some(*VIEW_ONLY.borrow()));
    }

    pub fn mode_changed(&self, session_id: u64, view_only: bool) {
        self.hub.send_modify(|s| {
            if let Some(c) = s
                .host
                .controllers
                .iter_mut()
                .find(|c| c.session_id == session_id)
            {
                c.view_only = view_only;
            }
        });
    }

    /// 会话已经通过认证并开始：只显示加密握手中确认过的名称。服务器的 Incoming 不发布到列表。
    pub fn admitted(&self, session_id: u64, ip: std::net::IpAddr, a: &Admitted) {
        self.hub.send_modify(|s| {
            s.host.controllers.push(crate::status::Controller {
                session_id,
                peer: airhand_proto::signal::Peer {
                    name: a.name.clone(),
                    device_id: [0; 16],
                    ip,
                },
                safety: Some(a.safety.clone()),
                terminal: a.mode == airhand_proto::intro::SessionMode::Terminal,
                application: a.mode == airhand_proto::intro::SessionMode::Application,
                extension: matches!(a.mode, airhand_proto::intro::SessionMode::Extension(_)),
                view_only: a.mode == airhand_proto::intro::SessionMode::ViewOnly,
            });
        });
    }
}

impl Gate for DesktopGate {
    fn view_only(&self) -> watch::Receiver<bool> {
        VIEW_ONLY.subscribe()
    }

    fn identity(&self) -> Identity {
        self.identity.clone()
    }

    fn begin_pairing(&self) -> Option<Box<dyn PairingAttempt + '_>> {
        self.pairing.begin()
    }

    fn is_known(&self, key: &PublicKey) -> bool {
        self.pairing.is_known(key)
    }

    /// 远程终端：本机用户没关掉就提供（见 `host::terminal`）
    fn terminal(&self) -> bool {
        super::terminal::allowed()
    }

    fn extension(&self) -> bool {
        super::virtual_display::available()
    }

    #[cfg(windows)]
    fn application(&self) -> bool {
        super::capture::window::supported()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 托盘里的配对过几个跟着变；更换控制码时全部忘掉
    #[test]
    fn the_tray_follows_the_pairing_state() {
        let hub = crate::status::new_hub();
        let gate = DesktopGate::load(hub.clone());
        let key = *Identity::generate().public();
        assert!(gate.begin_pairing().unwrap().complete(key, "PC"));
        assert!(gate.is_known(&key));
        assert_eq!(hub.borrow().host.paired, 1);
        gate.reset();
        assert!(!gate.is_known(&key));
        assert_eq!(hub.borrow().host.paired, 0);
    }
}
