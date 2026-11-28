use std::path::PathBuf;

use clap::Parser;
use ferroacs_server::Config;

#[derive(Parser)]
#[command(
    name = "ferroacs-server",
    version,
    about = "TR-069 + TR-369 Auto Configuration Server"
)]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, env = "FERROACS_CONFIG")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .init();
    let args = Args::parse();
    let config = Config::load(args.config.as_deref())?;
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, tls = config.tls.is_some(), "ferroacs-server starting");
    ferroacs_server::serve(config, listener, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}
