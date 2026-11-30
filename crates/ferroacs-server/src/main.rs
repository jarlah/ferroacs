use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ferroacs_server::Config;
use ferroacs_server::admin::AdminCommand;
use tracing_subscriber::fmt::writer::BoxMakeWriter;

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
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (the default).
    Serve,
    #[command(flatten)]
    Admin(AdminCommand),
}

fn main() -> anyhow::Result<()> {
    ferroacs_server::runtime().build()?.block_on(run())
}

async fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    // Admin subcommands keep stdout for their output (a token can be piped), so they log to
    // stderr.
    let writer = if matches!(args.command, Some(Command::Admin(_))) {
        BoxMakeWriter::new(std::io::stderr)
    } else {
        BoxMakeWriter::new(std::io::stdout)
    };
    tracing_subscriber::fmt()
        .with_writer(writer)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .init();
    if let Some(Command::Admin(command)) = args.command {
        let config = Config::load_for_admin(args.config.as_deref())?;
        // Connecting applies pending migrations.
        let pool = ferroacs_storage::connect(&config.database_url, 2).await?;
        let output = ferroacs_server::admin::run(&config, &pool, command).await?;
        println!("{output}");
        return Ok(());
    }
    let config = Config::load(args.config.as_deref())?;
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, tls = config.tls.is_some(), "ferroacs-server starting");
    ferroacs_server::serve(config, listener, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}
