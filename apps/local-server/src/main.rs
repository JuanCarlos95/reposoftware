use anyhow::{bail, Context, Result};
use local_server::{build_router, open_db, run_sync_loop, sync_devices, AppState};
use std::{env, net::SocketAddr, sync::Arc, time::Duration};
use transport::{client_for, serve_with_optional_tls, tls_paths};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let database_url =
        env::var("LOCAL_DATABASE_URL").unwrap_or_else(|_| "sqlite://loja-local.db".to_string());
    let db = open_db(&database_url).await?;

    // Caixas não são cadastrados aqui: o cadastro é do central e chega pela réplica.
    let central_base =
        env::var("CENTRAL_BASE_URL").unwrap_or_else(|_| "https://127.0.0.1:8081".into());
    let gateway_token = env::var("GATEWAY_TOKEN")
        .context("GATEWAY_TOKEN must be set to the credential issued by central enroll-gateway")?;
    let central_ca = match env::var("CENTRAL_CA_CERT") {
        Ok(path) => Some(std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?),
        Err(_) => None,
    };
    let http = client_for(central_ca.as_deref())?;
    let mut state = AppState::new(db, central_base, gateway_token, http)?;
    if let Ok(ttl) = env::var("SESSION_TTL_SECS") {
        state.session_ttl_secs = ttl.parse().context("SESSION_TTL_SECS must be an integer")?;
    }
    let state = Arc::new(state);

    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("sync-devices") {
        let devices = sync_devices(&state)
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        let employees = local_server::sync_employees(&state)
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        println!("réplica de caixas: {devices:?}");
        println!("réplica de funcionários: {employees:?}");
        return Ok(());
    }
    if let Some(other) = args.first() {
        bail!("unknown command: {other}");
    }

    let interval = Duration::from_secs(
        env::var("SYNC_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30),
    );
    tokio::spawn(run_sync_loop(state.clone(), interval));

    let address: SocketAddr = env::var("LOCAL_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
        .context("LOCAL_BIND must be host:port")?;
    let tls = tls_paths(
        env::var("LOCAL_TLS_CERT").ok(),
        env::var("LOCAL_TLS_KEY").ok(),
    )?;

    tracing::info!("local-server listening on {address}");
    serve_with_optional_tls(build_router(state), address, tls).await?;
    Ok(())
}
