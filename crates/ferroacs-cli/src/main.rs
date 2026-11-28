use clap::Parser;

#[tokio::main]
async fn main() {
    let cli = ferroacs_cli::Cli::parse();
    match ferroacs_cli::run(cli).await {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}
