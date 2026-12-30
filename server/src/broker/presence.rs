//! 设备在线状态订阅（按授权后的设备 ID 列表过滤，只向控制端推送完整快照）。
//!
//! 初始快照、替换订阅和状态变化都在 hosts 锁与 watchers 锁下完成（Hosts < Watchers）。

use std::collections::HashMap;

use airhand_proto::signal::DevicePresence;

use super::{Broker, SignalTx};

pub(super) struct Watcher {
    tx: SignalTx,
    generation: u32,
    devices: Vec<[u8; 16]>,
}

/// 控制端连接 ID → 订阅
pub(super) type Watchers = HashMap<u64, Watcher>;

impl Broker {
    /// 替换一条控制端连接的设备订阅。`allowed` 已经过控制面 `authorize/presence` 过滤。
    pub(super) fn set_watch(
        &self,
        conn_id: u64,
        tx: SignalTx,
        generation: u32,
        allowed: Vec<[u8; 16]>,
    ) {
        let hosts = self.hosts.lock();
        let mut watchers = self.watchers.lock();
        let mut dedup: Vec<[u8; 16]> = Vec::new();
        for id in allowed {
            if !dedup.contains(&id) {
                dedup.push(id);
            }
        }
        let snapshot = build_snapshot(&hosts, generation, &dedup);
        watchers.insert(
            conn_id,
            Watcher {
                tx: tx.clone(),
                generation,
                devices: dedup,
            },
        );
        tx.presence.send_replace(snapshot);
    }

    /// 设备上下线时刷新订阅了它的控制端快照。
    pub(super) fn presence_changed(&self, device_id: &[u8; 16], online: bool) {
        let hosts = self.hosts.lock();
        let watchers = self.watchers.lock();
        for w in watchers.values() {
            if !w.devices.contains(device_id) {
                continue;
            }
            // 即使状态没变也重算一次完整快照（幂等）
            let snapshot = build_snapshot(&hosts, w.generation, &w.devices);
            w.tx.presence.send_replace(snapshot);
            let _ = online;
        }
    }
}

fn build_snapshot(
    hosts: &HashMap<[u8; 16], super::host::HostEntry>,
    generation: u32,
    devices: &[[u8; 16]],
) -> DevicePresence {
    let mut snapshot = DevicePresence {
        generation,
        ..Default::default()
    };
    for id in devices {
        if hosts.contains_key(id) {
            snapshot.online.push(*id);
        } else {
            snapshot.offline.push(*id);
        }
    }
    snapshot
}
