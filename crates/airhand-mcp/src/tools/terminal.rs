use std::sync::Arc;

use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::PeerManager;
use crate::tools::{BoxFuture, ToolDef, ToolOutput, i_prop, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_terminal_open",
            title: "Open a terminal on the peer",
            description: "Open a new interactive pseudo-terminal on the peer (runs the host user's shell). Use terminal_write to send input and terminal_read to read output. Returns a numeric `terminal` id valid for this peer.",
            read_only: false,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "cols": i_prop("Terminal columns, default 120"),
                        "rows": i_prop("Terminal rows, default 30")
                    }),
                    &["peer"],
                )
            },
            handler: open,
        },
        ToolDef {
            name: "airhand_terminal_write",
            title: "Write to a peer terminal",
            description: "Send UTF-8 text (keystrokes / pasted text, e.g. \"ls\\n\") to a terminal opened on the peer. Data is chunked internally.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "terminal": i_prop("Terminal id returned by airhand_terminal_open"),
                        "data": s_prop("Text to write (UTF-8)")
                    }),
                    &["peer", "terminal", "data"],
                )
            },
            handler: write,
        },
        ToolDef {
            name: "airhand_terminal_read",
            title: "Read from a peer terminal",
            description: "Read buffered output from a terminal, waiting up to wait_ms for new output. Returns text, exit state and dropped byte count. timed_out=true with empty output just means nothing new arrived.",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "terminal": i_prop("Terminal id"),
                        "wait_ms": i_prop("How long to wait for output, 0..30000 (default 1000)"),
                        "max_bytes": i_prop("Maximum output bytes to return, 1..1048576 (default 65536)")
                    }),
                    &["peer", "terminal"],
                )
            },
            handler: read,
        },
        ToolDef {
            name: "airhand_terminal_resize",
            title: "Resize a peer terminal",
            description: "Tell the peer terminal its new size in columns and rows.",
            read_only: false,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "terminal": i_prop("Terminal id"),
                        "cols": i_prop("Columns"),
                        "rows": i_prop("Rows")
                    }),
                    &["peer", "terminal", "cols", "rows"],
                )
            },
            handler: resize,
        },
        ToolDef {
            name: "airhand_terminal_close",
            title: "Close a peer terminal",
            description: "End the shell running in a terminal on the peer. If the terminal already exited, this is a no-op.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "terminal": i_prop("Terminal id")
                    }),
                    &["peer", "terminal"],
                )
            },
            handler: close,
        },
        ToolDef {
            name: "airhand_exec",
            title: "Run a command on the peer",
            description: "Run a shell command on the peer non-interactively and return stdout+stderr text and the exit code. Uses a dedicated persistent shell per peer (PowerShell or POSIX sh; unsupported shells return unsupported_shell — use airhand_terminal_* then). A non-zero exit code is a normal result. Output is truncated to the last max_output_bytes bytes. For long-running or interactive programs use airhand_terminal_* instead.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "command": s_prop("Command line / script to run in the peer shell"),
                        "timeout_ms": i_prop("Timeout in ms, default 30000, max 300000"),
                        "max_output_bytes": i_prop("Keep at most this many trailing output bytes, default 65536, max 1048576")
                    }),
                    &["peer", "command"],
                )
            },
            handler: exec_tool,
        },
    ]
}

fn open(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let cols = a.u32_or("cols", 120)?.clamp(20, 500) as u16;
        let rows = a.u32_or("rows", 30)?.clamp(5, 200) as u16;
        let term = peer.terminal.open(cols, rows).await?;
        Ok(ToolOutput::json(json!({"terminal": term})))
    })
}

fn write(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        if !peer.terminal.term_exists(term) {
            return Err(ToolError::new("terminal_not_found", format!("no terminal {term} on this peer")));
        }
        let written = peer.terminal.write(term, a.str("data")?)?;
        Ok(ToolOutput::json(json!({"written": written})))
    })
}

fn read(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        if !peer.terminal.term_exists(term) {
            return Err(ToolError::new("terminal_not_found", format!("no terminal {term} on this peer")));
        }
        let r = peer
            .terminal
            .read(term, a.u64_or("wait_ms", 1000)?, a.u64_or("max_bytes", 65536)? as usize, &cancel)
            .await?;
        Ok(ToolOutput::json(json!({
            "output": r.output,
            "bytes": r.output.len(),
            "exited": r.exited,
            "exit_code": r.exit_code,
            "timed_out": r.timed_out,
            "dropped_bytes": r.dropped_bytes
        })))
    })
}

fn resize(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        if !peer.terminal.term_exists(term) {
            return Err(ToolError::new("terminal_not_found", format!("no terminal {term} on this peer")));
        }
        peer.terminal.resize(
            term,
            a.u32_or("cols", 120)?.clamp(20, 500) as u16,
            a.u32_or("rows", 30)?.clamp(5, 200) as u16,
        )?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn close(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        peer.terminal.close(term)?;
        if let Some(state) = *peer.exec.lock().await
            && state.term == term
        {
            *peer.exec.lock().await = None;
        }
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn exec_tool(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let command = a.str("command")?;
        let timeout_ms = a.u64_or("timeout_ms", 30_000)?.min(300_000);
        let max_out = a.u64_or("max_output_bytes", 65_536)?.min(1_048_576) as usize;
        let started = std::time::Instant::now();
        let out = peer.run_script(command, timeout_ms, max_out, &cancel).await?;
        Ok(ToolOutput::json(json!({
            "output": out.output,
            "exit_code": out.exit_code,
            "timed_out": out.timed_out,
            "duration_ms": started.elapsed().as_millis() as u64,
            "truncated_bytes": out.truncated_bytes
        })))
    })
}
