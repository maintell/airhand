//! 控制面配置（环境变量）。

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};

#[derive(Debug, Clone)]
pub struct Config {
    pub public_listen: SocketAddr,
    pub internal_listen: SocketAddr,
    pub db_path: PathBuf,
    pub data_dir: PathBuf,
    pub cert_names: Vec<String>,
    pub control_plane_name: String,
    /// 管理后台前端构建产物目录（`/admin/`）；None 表示未安装前端。
    pub admin_dir: Option<PathBuf>,
    /// 仅测试/本地开发：内部监听不做 mTLS（生产必须 false）。
    pub internal_insecure: bool,
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

/// 管理后台静态资源目录：镜像固定路径 `/usr/share/airhand/admin`，否则本地调试的 `control/admin/dist`。
pub fn default_admin_dir() -> Option<PathBuf> {
    let image = PathBuf::from("/usr/share/airhand/admin");
    if image.join("index.html").is_file() {
        return Some(image);
    }
    let local = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("admin")
        .join("dist");
    local.join("index.html").is_file().then_some(local)
}

/// 解析启动命令行里的全局引导参数（`--name`、`--cert-names`）并返回剩余的子命令参数。
/// 这些值只在首次启动写入实例设置，之后以后台配置为准。
pub fn apply_cli(config: &mut Config, args: &[String]) -> Result<Vec<String>> {
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" | "--control-plane-name" => {
                let v = args.get(i + 1).cloned().ok_or_else(|| anyhow!("missing value for --name"))?;
                if v.trim().is_empty() {
                    bail!("--name must not be empty");
                }
                config.control_plane_name = v;
                i += 2;
            }
            "--cert-names" => {
                let v = args.get(i + 1).cloned().ok_or_else(|| anyhow!("missing value for --cert-names"))?;
                let names: Vec<String> = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if names.is_empty() {
                    bail!("--cert-names must not be empty");
                }
                config.cert_names = names;
                i += 2;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }
    Ok(rest)
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let public_listen: SocketAddr = env("AIRHAND_CONTROL_LISTEN")
            .unwrap_or_else(|| "0.0.0.0:38443".into())
            .parse()
            .context("invalid AIRHAND_CONTROL_LISTEN")?;
        let internal_listen: SocketAddr = env("AIRHAND_CONTROL_INTERNAL_LISTEN")
            .unwrap_or_else(|| "127.0.0.1:38444".into())
            .parse()
            .context("invalid AIRHAND_CONTROL_INTERNAL_LISTEN")?;
        let data_dir = PathBuf::from(env("AIRHAND_CONTROL_DATA").unwrap_or_else(|| "data".into()));
        let db_path = env("AIRHAND_CONTROL_DB")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("control.db"));
        // 以下三项是首启默认值（真正生效的配置在实例设置表里，由管理后台维护）：
        // 进程引导只读取监听/数据目录/DB 这几个无法从数据库得知的项，其余一律不用环境变量。
        let cert_names: Vec<String> = vec!["localhost".into()];
        let control_plane_name = "Airhand Control".to_string();
        // 管理后台构建产物目录：镜像内固定路径优先，本地调试回退到 control/admin/dist
        let admin_dir = default_admin_dir();
        let internal_insecure = env("AIRHAND_CONTROL_INTERNAL_INSECURE")
            .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Ok(Self {
            public_listen,
            internal_listen,
            db_path,
            data_dir,
            cert_names,
            control_plane_name,
            admin_dir,
            internal_insecure,
        })
    }
}
