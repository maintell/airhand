//! Airhand 控制面（方案 A）：独立于数据面中继的身份、设备、策略、授权与审计服务。

pub mod audit;
pub mod auth;
pub mod agent;
pub mod client_access;
pub mod config;
pub mod db;
pub mod error;
pub mod grants;
pub mod ids;
pub mod meta;
pub mod pki;
pub mod policy;
pub mod routes;
pub mod scope_util;
pub mod settings;
pub mod workbench;

use std::sync::Arc;

use config::Config;
use db::Db;
use pki::Pki;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub pki: Arc<Pki>,
    pub config: Config,
}

/// TLS 握手时客户端提供的叶子证书（DER）；由监听层放进每个 HTTP 请求的 extensions。
/// `None`：没有提供客户端证书（浏览器等公开接口调用）。
#[derive(Clone)]
pub struct PeerCertChain(pub Option<Vec<u8>>);

/// 当前连接来自内部监听（true）还是公开监听（false）。
#[derive(Clone, Copy)]
pub struct InternalListener(pub bool);

impl AppState {
    pub fn new(config: Config, db: Db, pki: Arc<Pki>) -> Arc<Self> {
        Arc::new(Self { db, pki, config })
    }

    /// 测试用状态：内存数据库 + 内存 PKI + 给定配置。
    pub fn in_memory(config: Config) -> anyhow::Result<Arc<Self>> {
        let db = Db::open_in_memory()?;
        {
            let conn = db.lock();
            settings::seed_instance(&conn, &config.control_plane_name, &config.cert_names)?;
        }
        Ok(Arc::new(Self {
            db,
            pki: Pki::in_memory()?,
            config,
        }))
    }
}

pub fn build_router(state: Arc<AppState>) -> axum::Router {
    routes::public_router(state)
}

pub fn build_internal_router(state: Arc<AppState>) -> axum::Router {
    routes::internal_router(state)
}

/// 测试默认配置（独立临时数据目录）。
pub fn test_config() -> Config {
    Config {
        public_listen: "127.0.0.1:0".parse().unwrap(),
        internal_listen: "127.0.0.1:0".parse().unwrap(),
        db_path: std::path::PathBuf::from(":memory:"),
        data_dir: std::env::temp_dir().join(format!("airhand-control-test-{}", ids::uuid_v7())),
        cert_names: vec!["localhost".into()],
        control_plane_name: "Airhand Control Test".into(),
        admin_dir: None,
        internal_insecure: true,
    }
}
