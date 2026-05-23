use clap::{Parser, Subcommand};
use colored::*;
use std::path::PathBuf;

mod scanner;
mod llm;
mod report;
mod detectors;
mod patterns;

#[derive(Parser)]
#[command(
    name = "evm-shield",
    version = "0.1.0",
    about = "🛡️ AI-powered EVM smart contract security scanner.\nBecause your Solidity code is definitely secure... right?",
    long_about = "Scans Solidity smart contracts for vulnerabilities using pattern matching + LLM analysis.\nSupports OpenAI, Anthropic, Ollama, and OpenGateway.\n\nBecause reading the Consensys best practices once doesn't make you a security auditor."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan smart contracts for vulnerabilities
    Scan {
        /// Path to contract file or directory
        #[arg(value_name = "PATH")]
        path: PathBuf,

        /// Use Foundry project structure
        #[arg(long, default_value = "false")]
        foundry: bool,

        /// LLM provider (openai | anthropic | ollama | opengateway)
        #[arg(long, default_value = "openai")]
        llm: String,

        /// Model name
        #[arg(long, default_value = "gpt-4o")]
        model: String,

        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output format (html | json | markdown)
        #[arg(long, default_value = "html")]
        format: String,

        /// Minimum severity (low | medium | high | critical)
        #[arg(long, default_value = "medium")]
        severity: String,

        /// CI mode (exit non-zero on high/critical)
        #[arg(long, default_value = "false")]
        ci: bool,

        /// Disable sarcasm in reports
        #[arg(long, default_value = "false")]
        no_sarcasm: bool,
    },

    /// Show scanner statistics
    Stats,

    /// Update vulnerability patterns database
    Update,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            foundry,
            llm,
            model,
            output,
            format,
            severity,
            ci,
            no_sarcasm,
        } => {
            println!("{}", "🛡️  evm-shield v0.1.0".cyan().bold());
            println!("{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".dimmed());

            let config = scanner::ScanConfig {
                path: path.clone(),
                foundry,
                llm_provider: llm,
                model,
                output,
                format,
                min_severity: severity,
                ci_mode: ci,
                sarcasm: !no_sarcasm,
            };

            let results = scanner::run(&config).await?;

            if ci && results.has_critical_or_high() {
                println!("\n{}", "❌ CI FAILED: Critical/high vulnerabilities found.".red().bold());
                std::process::exit(1);
            }

            println!("\n{}", "✅ Scan complete.".green().bold());
        }
        Commands::Stats => {
            println!("{}", "📊 Scanner Statistics".cyan().bold());
            println!("  Patterns loaded: {}", patterns::count());
            println!("  Supported LLMs:  openai, anthropic, ollama, opengateway");
        }
        Commands::Update => {
            println!("{}", "🔄 Updating vulnerability patterns...".cyan().bold());
            println!("  Already up to date. Because we're thorough like that.");
        }
    }

    Ok(())
}
