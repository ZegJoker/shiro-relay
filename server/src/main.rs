use std::net::SocketAddr;

use shiro_relay_server::protocol::VERSION;
use shiro_relay_server::state::{AppState, RelayConfig};
use shiro_relay_server::build_router;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = RelayConfig::from_env();
    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .expect("valid HOST:PORT bind address");

    let auth_mode = if config.auth.token_secret.is_some() {
        "jwt"
    } else if config.auth.registration_key.is_some() {
        "registration-key"
    } else {
        "open"
    };
    let turn_enabled = config.turn.is_enabled();
    let proto = config.relay_protocol;

    let state = AppState::new(config);
    let app = build_router(state);

    tracing::info!(
        "shiro-relay v{VERSION} (rust) listening on http://{addr} (proto={proto}, auth={auth_mode}, turn={turn_enabled})"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutting down shiro-relay");
}
