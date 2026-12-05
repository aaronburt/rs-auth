use clap::Parser;
use rs_auth::cli::{self, Cli};

#[tokio::main]
async fn main() {
    let parsed = Cli::parse();
    if let Err(err) = cli::run(parsed).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
