use std::sync::Arc;

use airhand_proto::session::Platform;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::{PeerManager, exec, files};
use crate::tools::{BoxFuture, ToolDef, ToolOutput, b_prop, i_prop, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_read_file",
            title: "Read a file on the peer",
            description: "Read bytes from a file on the peer (as its signed-in user). Returns UTF-8 `text` when the bytes are valid UTF-8, otherwise `base64`. offset/max_bytes limit the range (max 4 MiB).",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "path": s_prop("Absolute or relative path on the peer OS"),
                        "offset": i_prop("Byte offset to start at, default 0"),
                        "max_bytes": i_prop("Maximum bytes to read, default 262144, max 4194304")
                    }),
                    &["peer", "path"],
                )
            },
            handler: read,
        },
        ToolDef {
            name: "airhand_write_file",
            title: "Write a file on the peer",
            description: "Write text or base64-encoded bytes to a file on the peer (as its signed-in user; at most 1 MiB). Pass exactly one of `content` or `content_base64`. Set append=true to append.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "path": s_prop("Path on the peer OS"),
                        "content": s_prop("UTF-8 text content"),
                        "content_base64": s_prop("Base64-encoded bytes"),
                        "append": b_prop("Append instead of overwrite (default false)")
                    }),
                    &["peer", "path"],
                )
            },
            handler: write,
        },
    ]
}

async fn shell_of(peer: &crate::peer::Peer) -> ToolResult<(exec::Shell, Platform)> {
    let state = peer.ensure_exec_shell().await?;
    let platform = peer.terminal.state().platform().unwrap_or(Platform::Linux);
    Ok((state.shell, platform))
}

fn read(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let path = a.str("path")?;
        let offset = a.u64_or("offset", 0)?;
        let max_bytes = a.u64_or("max_bytes", 262_144)?.min(4_194_304) as u32;
        let (shell, platform) = shell_of(&peer).await?;
        let script = files::read_script(shell, platform, path, offset, max_bytes);
        let out = peer.run_script(&script, 30_000, 6 * 1024 * 1024, &cancel).await?;
        if out.timed_out {
            return Err(ToolError::new("timeout", "reading the file timed out"));
        }
        let (bytes, size) = files::parse_read(&out.output)?;
        let eof = offset.saturating_add(bytes.len() as u64) >= size;
        let mut res = json!({"offset": offset, "bytes": bytes.len(), "size": size, "eof": eof});
        match String::from_utf8(bytes) {
            Ok(text) => {
                res["encoding"] = json!("utf8");
                res["text"] = json!(text);
            }
            Err(e) => {
                res["encoding"] = json!("base64");
                res["base64"] = json!(STANDARD.encode(e.as_bytes()));
            }
        }
        Ok(ToolOutput::json(res))
    })
}

fn write(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let path = a.str("path")?;
        let text = a.opt_str("content")?;
        let b64 = a.opt_str("content_base64")?;
        let bytes = match (text, b64) {
            (Some(t), None) => t.as_bytes().to_vec(),
            (None, Some(b)) => STANDARD
                .decode(b)
                .map_err(|e| ToolError::invalid(format!("content_base64 is not valid base64: {e}")))?,
            _ => return Err(ToolError::invalid("pass exactly one of `content` or `content_base64`")),
        };
        if bytes.len() > 1024 * 1024 {
            return Err(ToolError::invalid("write_file is limited to 1 MiB"));
        }
        let append = a.bool_or("append", false)?;
        let (shell, platform) = shell_of(&peer).await?;
        let script = files::write_script(shell, platform, path, &STANDARD.encode(&bytes), append);
        let out = peer.run_script(&script, 60_000, 64 * 1024, &cancel).await?;
        if out.timed_out {
            return Err(ToolError::new("timeout", "writing the file timed out"));
        }
        if out.exit_code != Some(0) {
            return Err(
                ToolError::new("file_error", format!("the peer shell exited with {:?}: {}", out.exit_code, out.output))
                    .hint("check the path and permissions on the peer"),
            );
        }
        Ok(ToolOutput::json(json!({"bytes_written": bytes.len()})))
    })
}
