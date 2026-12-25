use std::time::Duration;

use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::Peer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    PowerShell,
    Posix,
}

#[derive(Debug, Clone, Copy)]
pub struct ExecState {
    pub term: u32,
    pub shell: Shell,
}

pub fn probe_script(marker: &str) -> String {
    format!("$PSVersionTable.PSVersion.Major; echo '{marker}'\r")
}

pub fn parse_probe(output: &str, marker: &str) -> Option<Shell> {
    let clean = strip_ansi(output);
    let lines: Vec<&str> = clean.lines().collect();
    let pos = lines.iter().rposition(|l| l.trim() == marker)?;
    let before = &lines[..pos];
    let saw_ps = before.iter().rev().take(10).any(|l| {
        let t = l.trim();
        !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
    });
    Some(if saw_ps { Shell::PowerShell } else { Shell::Posix })
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('[') => {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\x07' || c == '\x1b' {
                        if c == '\x1b' {
                            let _ = chars.next();
                        }
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out.replace("\r\n", "\n").replace('\r', "")
}

/// 找最后一行以 `<marker>:` 开头；返回 (该行之前的字节偏移, 冒号后的内容)
pub fn split_marker(text: &str, marker: &str) -> Option<(usize, String)> {
    let mut offset = 0usize;
    let mut found = None;
    for line in text.split_inclusive('\n') {
        let clean = line.trim_matches(['\r', '\n', ' ', '\t']);
        if let Some(rest) = clean.strip_prefix(marker).and_then(|r| r.strip_prefix(':')) {
            found = Some((offset, rest.trim().to_string()));
        }
        offset += line.len();
    }
    found
}

pub fn build_script(shell: Shell, command: &str, marker: &str) -> String {
    match shell {
        Shell::PowerShell => format!(
            "$global:LASTEXITCODE = 0\n{command}\n$__ah_code = if ($?) {{ if ($global:LASTEXITCODE -ne 0) {{ $global:LASTEXITCODE }} else {{ 0 }} }} else {{ if ($global:LASTEXITCODE -ne 0) {{ $global:LASTEXITCODE }} else {{ 1 }} }}\nWrite-Output \"{marker}:$__ah_code\"\n"
        ),
        Shell::Posix => format!(
            "{command}\n__ah_rc=$?\nprintf '\\n{marker}:%s\\n' \"$__ah_rc\"\n"
        ),
    }
}

pub fn parse_result(output: &str, marker: &str) -> Option<(String, i32)> {
    let clean = strip_ansi(output);
    let (pos, code) = split_marker(&clean, marker)?;
    let text = clean[..pos].trim_end_matches(['\n', ' ']).to_string();
    Some((text, code.parse().ok()?))
}

/// 只保留末尾 `limit` 字节（字符边界），前面的计入 skipped
pub struct Accum {
    pub text: String,
    pub skipped: u64,
    limit: usize,
}

impl Accum {
    pub fn new(limit: usize) -> Self {
        Self { text: String::new(), skipped: 0, limit }
    }
    pub fn push(&mut self, s: &str) {
        self.text.push_str(s);
        if self.text.len() > self.limit {
            let mut cut = self.text.len() - self.limit;
            while cut < self.text.len() && !self.text.is_char_boundary(cut) {
                cut += 1;
            }
            self.text.drain(..cut);
            self.skipped += cut as u64;
        }
    }
    pub fn finish(self) -> (String, u64) {
        (self.text, self.skipped)
    }
}

pub struct ExecOutcome {
    pub output: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated_bytes: u64,
}

fn marker(prefix: &str) -> String {
    format!("{prefix}{:08x}{:08x}", rand::random::<u32>(), rand::random::<u32>())
}

async fn drain_quiet(terminal: &crate::peer::terminal::TerminalSession, term: u32) -> String {
    let mut out = String::new();
    loop {
        let r = match terminal.read(term, 20, 64 * 1024, &Cancel::new()).await {
            Ok(r) => r,
            Err(_) => break,
        };
        out.push_str(&r.output);
        if r.output.is_empty() || r.timed_out {
            break;
        }
    }
    out
}

impl Peer {
    /// 取（必要时建立并探测）这个 peer 的专用 exec shell
    pub async fn ensure_exec_shell(&self) -> ToolResult<ExecState> {
        let mut slot = self.exec.lock().await;
        if let Some(s) = *slot {
            return Ok(s);
        }
        let term = self.terminal.open(120, 40).await?;
        let probe = marker("__AIRHAND_PROBE_");
        self.terminal.write(term, &probe_script(&probe))?;
        let mut acc = Accum::new(64 * 1024);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let shell = loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                let _ = self.terminal.close(term);
                return Err(
                    ToolError::new("unsupported_shell", "the host shell didn't answer the probe")
                        .hint("the host's terminal shell may be cmd.exe; use airhand_terminal_* tools instead"),
                );
            }
            let step = left.min(Duration::from_millis(500)).as_millis() as u64;
            let r = match self.terminal.read(term, step, 64 * 1024, &Cancel::new()).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.terminal.close(term);
                    return Err(e);
                }
            };
            acc.push(&r.output);
            if let Some(shell) = parse_probe(&acc.text, &probe) {
                break shell;
            }
            if r.exited || r.failed.is_some() || r.closed.is_some() {
                let _ = self.terminal.close(term);
                return Err(
                    ToolError::new("unsupported_shell", "the host shell exited before answering the probe")
                        .hint("use airhand_terminal_* tools instead"),
                );
            }
        };
        let _ = drain_quiet(&self.terminal, term).await;
        let state = ExecState { term, shell };
        *slot = Some(state);
        Ok(state)
    }

    pub async fn run_script(
        &self,
        script: &str,
        timeout_ms: u64,
        collect_limit: usize,
        cancel: &Cancel,
    ) -> ToolResult<ExecOutcome> {
        let _serial = self.exec_busy.lock().await;
        let state = self.ensure_exec_shell().await?;
        let marker = marker("__AIRHAND_EXEC_");
        let full = build_script(state.shell, script, &marker);
        // 终端是伪终端：交互式 shell（PSReadLine 等）只把 CR 当成回车，`\n` 只是被插进命令行
        let input = full.replace('\n', "\r");
        self.terminal.write(state.term, &input)?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.min(300_000));
        let mut acc = Accum::new(collect_limit + 4096);
        loop {
            let r = self.terminal.read(state.term, 200, 64 * 1024, cancel).await?;
            acc.push(&r.output);
            // 终端输出里夹着 ANSI 光标/颜色序列，标记行前面也可能有，所以先清理再找标记
            let clean = strip_ansi(&acc.text);
            if let Some((pos, code)) = split_marker(&clean, &marker) {
                let code: i32 = code.parse().unwrap_or(1);
                let body = clean[..pos].to_string();
                let mut out = Accum::new(collect_limit);
                out.push(&body);
                let (output, skipped) = out.finish();
                return Ok(ExecOutcome { output, exit_code: Some(code), timed_out: false, truncated_bytes: acc.skipped + skipped });
            }
            if r.exited || r.closed.is_some() || r.failed.is_some() {
                let (output, skipped) = acc.finish();
                return Ok(ExecOutcome { output: strip_ansi(&output), exit_code: r.exit_code, timed_out: false, truncated_bytes: skipped });
            }
            let now = tokio::time::Instant::now();
            if now >= deadline || cancel.is_cancelled() {
                let _ = self.terminal.close(state.term);
                *self.exec.lock().await = None;
                let (output, skipped) = acc.finish();
                return Ok(ExecOutcome { output: strip_ansi(&output), exit_code: None, timed_out: true, truncated_bytes: skipped });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_csi_and_osc() {
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m plain"), "red plain");
        assert_eq!(strip_ansi("a\x1b]0;title\x07b"), "ab");
    }

    #[test]
    fn split_marker_ignores_echoed_command_lines() {
        let text = "PS C:\\> Write-Output '__AIRHAND_EXEC_x__:0'\r\n__AIRHAND_EXEC_x__:0\r\nPS C:\\>";
        let (pos, code) = split_marker(text, "__AIRHAND_EXEC_x__").unwrap();
        assert_eq!(code, "0");
        assert!(text[..pos].contains("Write-Output"));
    }

    #[test]
    fn parse_probe_detects_powershell_and_posix() {
        let ps = "PS C:\\> $PSVersionTable.PSVersion.Major; echo '__AH_PROBE__'\r\n7\r\n__AH_PROBE__\r\nPS C:\\>";
        assert_eq!(parse_probe(ps, "__AH_PROBE__"), Some(Shell::PowerShell));
        let sh = "$ $PSVersionTable.PSVersion.Major; echo '__AH_PROBE__'\r\n.PSVersion.Major: command not found\r\n__AH_PROBE__\r\n$ ";
        assert_eq!(parse_probe(sh, "__AH_PROBE__"), Some(Shell::Posix));
    }

    #[test]
    fn posix_and_powershell_scripts_append_marker() {
        let s = build_script(Shell::Posix, "echo hi", "__M__");
        assert!(s.contains("echo hi") && s.contains("printf") && s.contains("__M__"));
        let p = build_script(Shell::PowerShell, "Write-Output hi", "__M__");
        assert!(p.contains("Write-Output hi") && p.contains("Write-Output \"__M__:$__ah_code\""));
    }

    #[test]
    fn parse_result_returns_exit_code_and_text() {
        let out = "echo hi\r\nhi\r\n__M__:3\r\n";
        let (text, code) = parse_result(out, "__M__").unwrap();
        assert_eq!(code, 3);
        assert!(text.contains("hi"));
    }

    #[test]
    fn accum_keeps_tail_and_counts_truncated_bytes() {
        let mut a = Accum::new(8);
        a.push("1234");
        a.push("5678");
        a.push("90");
        let (s, skipped) = a.finish();
        assert_eq!(skipped, 2);
        assert_eq!(s, "34567890");
    }
}
