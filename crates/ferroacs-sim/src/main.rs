use std::time::Duration;

use clap::{Parser, Subcommand};
use ferroacs_sim::cwmp::{Cpe, CpeConfig};
use ferroacs_sim::load::{self, LoadConfig};

#[derive(Parser)]
#[command(name = "ferroacs-sim", version, about = "CPE simulator for ferroacs")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a single TR-069 session and print what happened.
    Session {
        #[arg(long, default_value = "http://127.0.0.1:8080/cwmp")]
        acs: String,
        #[arg(long, default_value = "SIM0000000001")]
        serial: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Sustained load: `rate` sessions/s for `duration` seconds over `devices` devices.
    Load {
        #[arg(long, default_value = "http://127.0.0.1:8080/cwmp")]
        acs: String,
        #[arg(long, default_value_t = 10_000)]
        devices: u64,
        #[arg(long, default_value_t = 0)]
        first_serial: u64,
        #[arg(long, default_value_t = 116.0)]
        rate: f64,
        #[arg(long, default_value_t = 60)]
        duration: u64,
        #[arg(long, default_value_t = 2000)]
        max_in_flight: usize,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    match Args::parse().cmd {
        Cmd::Session {
            acs,
            serial,
            username,
            password,
        } => {
            let mut c = CpeConfig::new(&acs, &serial)?;
            c.username = username;
            c.password = password;
            let mut cpe = Cpe::new(c, reqwest::Client::new())?;
            let stats = cpe.session(&[]).await?;
            println!(
                "rpcs: {:?}, http requests: {}, took {:?}",
                stats.rpcs, stats.http_requests, stats.duration
            );
        }
        Cmd::Load {
            acs,
            devices,
            first_serial,
            rate,
            duration,
            max_in_flight,
            username,
            password,
        } => {
            let report = load::run(LoadConfig {
                acs_url: acs,
                username,
                password,
                devices,
                first_serial,
                rate,
                duration: Duration::from_secs(duration),
                max_in_flight,
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
