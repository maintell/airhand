//! Airhand 控制面入口：公开 HTTPS 与管理 API、内部 mTLS API、CLI（bootstrap/relay-cert）。

use std::net::SocketAddr;
use std::time::Duration;

use airhand_control::config::Config;
use airhand_control::db::Db;
use airhand_control::pki::Pki;
use airhand_control::{AppState, InternalListener, PeerCertChain, build_internal_router, build_router};
use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use axum::extract::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut config = Config::from_env()?;
    let args = airhand_control::config::apply_cli(&mut config, &raw_args)?;
    match args.first().map(String::as_str) {
        Some("bootstrap") => return cli_bootstrap(&config, &args[1..]),
        Some("relay-cert") => return cli_relay_cert(&config, &args[1..]),
        Some("settings") => return cli_settings(&config, &args[1..]),
        Some(other) => bail!("unknown command {other}"),
        None => {}
    }

    let (db, pki) = open_db_and_pki(&config)?;
    let state = AppState::new(config.clone(), db, pki.clone());

    let public_listener = TcpListener::bind(config.public_listen)
        .await
        .with_context(|| format!("can't listen on {}", config.public_listen))?;
    let internal_listener = TcpListener::bind(config.internal_listen)
        .await
        .with_context(|| format!("can't listen on {}", config.internal_listen))?;

    info!(
        public = %config.public_listen,
        internal = %config.internal_listen,
        db = %config.db_path.display(),
        data = %config.data_dir.display(),
        admin = ?config.admin_dir,
        "Airhand control plane started"
    );

    let public_router = build_router(state.clone());
    let internal_router = build_internal_router(state);
    let public_tls = pki.public_tls()?;
    let (tx, _) = tokio::sync::watch::channel(false);

    let public_task = tokio::spawn(serve_tls(
        public_listener,
        public_router,
        Some(public_tls),
        tx.subscribe(),
        false,
    ));
    let internal_tls = if config.internal_insecure {
        warn!("AIRHAND_CONTROL_INTERNAL_INSECURE is set: internal API is served without mTLS (test only)");
        None
    } else {
        Some(pki.internal_tls()?)
    };
    let internal_task = tokio::spawn(serve_tls(
        internal_listener,
        internal_router,
        internal_tls,
        tx.subscribe(),
        true,
    ));

    shutdown_signal().await;
    let _ = tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = public_task.await;
        let _ = internal_task.await;
    })
    .await;
    info!("shutting down…");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signal");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// 提供 TLS 或纯 HTTP（仅测试用的内部 insecure 模式）监听。
async fn serve_tls(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    internal: bool,
) {
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    warn!("accepting a connection failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = shutdown.changed() => {
                if *shutdown.borrow() { return; }
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let router = router.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            match tls {
                Some(acceptor) => {
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                        Ok(Ok(stream)) => {
                            let peer_cert = stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|c| c.first().map(|c| c.as_ref().to_vec()));
                            http1(stream, peer, router, internal, peer_cert).await;
                        }
                        Ok(Err(e)) => debug!(%peer, "TLS handshake failed: {e}"),
                        Err(_) => debug!(%peer, "TLS handshake timed out"),
                    }
                }
                None => http1(tcp, peer, router, internal, None).await,
            }
        });
    }
}

async fn http1<I>(
    io: I,
    peer: SocketAddr,
    router: Router,
    internal: bool,
    peer_cert: Option<Vec<u8>>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = router.map_request(move |mut req: Request<Incoming>| {
        req.extensions_mut().insert(PeerCertChain(peer_cert.clone()));
        req.extensions_mut().insert(InternalListener(internal));
        req
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(service))
        .with_upgrades();
    if let Err(e) = conn.await {
        debug!(%peer, "HTTP connection ended: {e}");
    }
}

/// 打开数据库并在首次启动时把引导默认值写入实例设置，然后加载/生成 PKI。
fn open_db_and_pki(config: &Config) -> Result<(Db, std::sync::Arc<Pki>)> {
    let db = Db::open(&config.db_path)?;
    let names = {
        let conn = db.lock();
        airhand_control::settings::seed_instance(&conn, &config.control_plane_name, &config.cert_names)?;
        airhand_control::auth::sync_system_role_permissions(&conn)?;
        airhand_control::settings::cert_names(&conn, &config.cert_names)
    };
    let pki = Pki::load_or_create(&config.data_dir, &names)?;
    Ok((db, pki))
}

fn cli_bootstrap(config: &Config, args: &[String]) -> Result<()> {
    let mut slug = None;
    let mut name = None;
    let mut email = None;
    let mut password = None;
    let mut i = 0;
    while i < args.len() {
        let key = &args[i];
        let val = args.get(i + 1).cloned().ok_or_else(|| anyhow!("missing value for {key}"))?;
        match key.as_str() {
            "--tenant-slug" => slug = Some(val),
            "--tenant-name" => name = Some(val),
            "--admin-email" => email = Some(val),
            "--admin-password" => password = Some(val),
            _ => bail!("unknown bootstrap option {key}"),
        }
        i += 2;
    }
    let slug = slug.unwrap_or_else(|| "default".into());
    let name = name.unwrap_or_else(|| "Default".into());
    let email = email.ok_or_else(|| anyhow!("--admin-email is required"))?;
    let password = password.ok_or_else(|| anyhow!("--admin-password is required"))?;
    let db = Db::open(&config.db_path)?;
    {
        let conn = db.lock();
        airhand_control::settings::seed_instance(&conn, &config.control_plane_name, &config.cert_names)?;
    }
    let result = airhand_control::auth::bootstrap(&db, &slug, &name, &email, &password)?;
    println!(
        "{}",
        serde_json::json!({
            "tenantId": result.tenant_id,
            "userId": result.user_id,
            "email": email,
            "db": config.db_path
        })
    );
    Ok(())
}

fn cli_relay_cert(config: &Config, args: &[String]) -> Result<()> {
    let relay_id = args.first().ok_or_else(|| anyhow!("usage: relay-cert <relay-id> [cert-out] [key-out]"))?;
    let (_db, pki) = open_db_and_pki(config)?;
    let (cert, key) = pki.issue_relay_cert(relay_id)?;
    match (args.get(1), args.get(2)) {
        (Some(cert_path), Some(key_path)) => {
            std::fs::write(cert_path, &cert)?;
            std::fs::write(key_path, &key)?;
            println!("{}", serde_json::json!({"cert": cert_path, "key": key_path, "relayId": relay_id}));
        }
        _ => {
            println!("{}", serde_json::json!({"relayId": relay_id, "certPem": cert, "keyPem": key}));
        }
    }
    Ok(())
}

/// 容器内应急运维设置命令（不走环境变量）：`settings get` / `settings set <key> <json>`。
fn cli_settings(config: &Config, args: &[String]) -> Result<()> {
    let db = Db::open(&config.db_path)?;
    let conn = db.lock();
    airhand_control::settings::seed_instance(&conn, &config.control_plane_name, &config.cert_names)?;
    match args.first().map(String::as_str) {
        Some("get") | None => {
            println!(
                "{}",
                serde_json::to_string_pretty(&airhand_control::settings::instance_settings(&conn))?
            );
            Ok(())
        }
        Some("set") => {
            let key = args.get(1).ok_or_else(|| anyhow!("usage: settings set <key> <json>"))?;
            let raw = args.get(2).ok_or_else(|| anyhow!("usage: settings set <key> <json>"))?;
            let value: serde_json::Value = serde_json::from_str(raw).context("value must be valid JSON")?;
            let patch = serde_json::json!({ key.as_str(): value });
            let (merged, _changed) = airhand_control::settings::patch_instance(&conn, &patch)
                .map_err(|e| anyhow!("invalid setting: {e}"))?;
            println!("{}", serde_json::to_string_pretty(&merged)?);
            Ok(())
        }
        Some(other) => bail!(
            "unknown settings subcommand {other} (usage: settings get | settings set <key> <json>)"
        ),
    }
}
