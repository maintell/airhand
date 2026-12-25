use std::sync::Arc;

use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::ToolResult;
use crate::peer::{IDLE_TTL, PeerManager};
use crate::tools::{BoxFuture, ToolDef, ToolOutput, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_peer_list",
            title: "List paired devices and connected peers",
            description: "List saved devices (from Airhand's “My devices”) and the peer handles currently connected in this MCP server. Read-only.",
            read_only: true,
            destructive: false,
            open_world: false,
            schema: || schema_object(json!({}), &[]),
            handler: list,
        },
        ToolDef {
            name: "airhand_peer_connect",
            title: "Connect to a peer",
            description: "Connect to a saved device (by name/alias/code) or a 6-digit control code. Returns a `peer` handle; pass it to every other tool. On first connection the host may require its pairing code: call again with `pairing` when you get `pairing_required`.",
            read_only: false,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "device": s_prop("Saved device name, alias or 6-digit code"),
                        "code": s_prop("6-digit control code (digits, spaces allowed)"),
                        "pairing": s_prop("6-digit pairing code shown in Airhand on the host, when the host requires one")
                    }),
                    &[],
                )
            },
            handler: connect,
        },
        ToolDef {
            name: "airhand_peer_status",
            title: "Peer session status",
            description: "Return connection and session state for a peer handle (host name, OS, terminal and desktop session state). Read-only.",
            read_only: true,
            destructive: false,
            open_world: false,
            schema: || schema_object(json!({"peer": s_prop("Peer handle returned by airhand_peer_connect")}), &["peer"]),
            handler: status,
        },
        ToolDef {
            name: "airhand_peer_disconnect",
            title: "Disconnect a peer",
            description: "Disconnect the sessions behind a peer handle and forget the handle. Terminals still running on the host are kept by Airhand's detach rule; close them first with airhand_terminal_close if you want them ended.",
            read_only: false,
            destructive: true,
            open_world: false,
            schema: || schema_object(json!({"peer": s_prop("Peer handle returned by airhand_peer_connect")}), &["peer"]),
            handler: disconnect,
        },
    ]
}

fn list(peers: Arc<PeerManager>, _: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        peers.sweep(IDLE_TTL);
        let devices: Vec<Value> = peers
            .devices()
            .into_iter()
            .map(|d| json!({"name": d.name, "alias": d.alias, "code": d.code, "os": d.os}))
            .collect();
        let connected: Vec<Value> = peers.list().iter().map(|p| p.summary()).collect();
        Ok(ToolOutput::json(json!({ "devices": devices, "peers": connected })))
    })
}

fn connect(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let args = Args::new(args)?;
        let peer = peers.connect(&args).await?;
        let info = json!({
            "peer": peer.handle,
            "code": peer.code,
            "host_name": peer.info.host_name,
            "os": peer.info.host_os,
            "host_key": peer.host_key,
            "safety": peer.info.safety
        });
        Ok(ToolOutput::json(info))
    })
}

fn status(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let args = Args::new(args)?;
        let peer = peers.get(args.str("peer")?)?;
        let desktop = { peer.desktop.lock().await.as_ref().map(|s| s.status_json()) };
        Ok(ToolOutput::json(json!({
            "peer": peer.handle,
            "code": peer.code,
            "host_name": peer.info.host_name,
            "os": peer.info.host_os,
            "terminal_alive": peer.terminal.alive(),
            "desktop": desktop
        })))
    })
}

fn disconnect(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let args = Args::new(args)?;
        let handle = args.str("peer")?.to_owned();
        let peer = peers.get(&handle)?;
        peers.remove(&handle);
        if let Ok(svc) = peers.service().await {
            svc.disconnect(peer.sid());
        }
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}
