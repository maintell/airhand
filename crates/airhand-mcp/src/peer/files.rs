use airhand_proto::session::Platform;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::{ToolError, ToolResult};
use crate::peer::exec::{Shell, split_marker, strip_ansi};

pub const BEGIN: &str = "__AIRHAND_FILE_BEGIN__";
pub const END: &str = "__AIRHAND_FILE_END__";
pub const HEREDOC: &str = "__AIRHAND_EOF__";

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
pub fn wrap76(s: &str) -> String {
    s.as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn read_script(shell: Shell, _platform: Platform, path: &str, offset: u64, max_bytes: u32) -> String {
    match shell {
        Shell::PowerShell => format!(
            "Write-Output \"{BEGIN}\"\n$__ah_fs = [System.IO.File]::OpenRead({p})\ntry {{ $__ah_fs.Seek({offset}, [System.IO.SeekOrigin]::Begin) | Out-Null; $__ah_buf = New-Object byte[] {max_bytes}; $__ah_n = $__ah_fs.Read($__ah_buf, 0, {max_bytes}); Write-Output ([Convert]::ToBase64String($__ah_buf, 0, $__ah_n)); Write-Output (\"{END}:\" + $__ah_fs.Length) }} finally {{ $__ah_fs.Dispose() }}\n",
            p = ps_quote(path)
        ),
        Shell::Posix => {
            let q = sh_quote(path);
            let skip = offset.saturating_add(1);
            format!(
                "echo {BEGIN}\ntail -c +{skip} -- {q} | head -c {max_bytes} | base64\necho \"{END}:$(wc -c < {q} | tr -d ' ')\"\n"
            )
        }
    }
}

pub fn write_script(shell: Shell, platform: Platform, path: &str, base64: &str, append: bool) -> String {
    let wrapped = wrap76(base64);
    match shell {
        Shell::PowerShell => {
            let open = if append {
                format!(
                    "$__ah_fs = [System.IO.File]::Open({p}, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)\ntry {{ $__ah_fs.Write($__ah_bytes, 0, $__ah_bytes.Length) }} finally {{ $__ah_fs.Dispose() }}",
                    p = ps_quote(path)
                )
            } else {
                format!("[System.IO.File]::WriteAllBytes({p}, $__ah_bytes)", p = ps_quote(path))
            };
            format!("$__ah_bytes = [Convert]::FromBase64String(@'\n{wrapped}\n'@)\n{open}\n")
        }
        Shell::Posix => {
            let flag = if platform == Platform::Mac { "-D" } else { "-d" };
            let redir = if append { ">>" } else { ">" };
            format!("base64 {flag} {redir} {p} <<'{HEREDOC}'\n{wrapped}\n{HEREDOC}\n", p = sh_quote(path))
        }
    }
}

pub fn parse_read(output: &str) -> ToolResult<(Vec<u8>, u64)> {
    let clean = strip_ansi(output);
    let (pos, suffix) = split_marker(&clean, END)
        .ok_or_else(|| ToolError::new("file_error", "the peer didn't finish reading the file"))?;
    let size: u64 = suffix
        .parse()
        .map_err(|_| ToolError::new("file_error", format!("bad file size from peer: {suffix:?}")))?;
    let before = &clean[..pos];
    let Some(start) = before.lines().position(|l| l.trim() == BEGIN) else {
        return Err(ToolError::new("file_error", "the peer response is missing the begin marker"));
    };
    let b64: String = before.lines().skip(start + 1).collect::<Vec<_>>().join("");
    let b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD
        .decode(b64)
        .map_err(|e| ToolError::new("file_error", format!("bad base64 from peer: {e}")))?;
    Ok((bytes, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_are_shell_safe() {
        assert_eq!(sh_quote("/tmp/a b'c"), "'/tmp/a b'\\''c'");
        assert_eq!(ps_quote("C:\\it's.txt"), "'C:\\it''s.txt'");
        assert_eq!(wrap76(&"A".repeat(160)), format!("{}\n{}\n{}", "A".repeat(76), "A".repeat(76), "A".repeat(8)));
    }

    #[test]
    fn scripts_use_platform_specific_decoder_and_quotes() {
        let mac = write_script(Shell::Posix, Platform::Mac, "/tmp/x y", "QUJD", false);
        assert!(mac.contains("base64 -D > '/tmp/x y' <<'__AIRHAND_EOF__'"));
        let linux = write_script(Shell::Posix, Platform::Linux, "/tmp/x", "QUJD", true);
        assert!(linux.contains("base64 -d >> '/tmp/x' <<'__AIRHAND_EOF__'"));
        let ps = write_script(Shell::PowerShell, Platform::Windows, "C:\\a b.txt", "QUJD", false);
        assert!(ps.contains("[Convert]::FromBase64String(@'"));
        assert!(ps.contains("[System.IO.File]::WriteAllBytes('C:\\a b.txt', $__ah_bytes)"));
        let rd = read_script(Shell::PowerShell, Platform::Windows, "C:\\a.txt", 10, 4096);
        assert!(rd.contains("$__ah_fs.Seek(10, [System.IO.SeekOrigin]::Begin)"));
        assert!(rd.contains("__AIRHAND_FILE_END__"));
    }

    #[test]
    fn parse_read_decodes_base64_between_markers() {
        let out = "echo hi\r\n__AIRHAND_FILE_BEGIN__\r\nQUJD\r\nREVG\r\n__AIRHAND_FILE_END__:7\r\n";
        let (bytes, size) = parse_read(out).unwrap();
        assert_eq!(bytes, b"ABCDEF");
        assert_eq!(size, 7);
        assert!(parse_read("nothing").is_err());
    }
}
