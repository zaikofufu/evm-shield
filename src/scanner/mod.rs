use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Scan configuration
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub path: PathBuf,
    pub foundry: bool,
    pub llm_provider: String,
    pub model: String,
    pub output: Option<PathBuf>,
    pub format: String,
    pub min_severity: String,
    pub ci_mode: bool,
    pub sarcasm: bool,
}

/// Severity levels
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Medium,
        }
    }

    pub fn emoji(&self) -> &str {
        match self {
            Severity::Low => "ℹ️",
            Severity::Medium => "⚠️",
            Severity::High => "🔥",
            Severity::Critical => "💀",
        }
    }
}

/// A single vulnerability finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub line: Option<usize>,
    pub description: String,
    pub fix: String,
    pub sarcasm: Option<String>,
    pub cwe: Option<String>,
    pub confidence: f32,
}

/// Scan results
#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResults {
    pub findings: Vec<Finding>,
    pub contracts_scanned: usize,
    pub scan_duration_ms: u64,
    pub llm_used: String,
}

impl ScanResults {
    pub fn has_critical_or_high(&self) -> bool {
        self.findings.iter().any(|f| {
            matches!(f.severity, Severity::Critical | Severity::High)
        })
    }

    pub fn count_by_severity(&self) -> (usize, usize, usize, usize) {
        let mut critical = 0;
        let mut high = 0;
        let mut medium = 0;
        let mut low = 0;
        for f in &self.findings {
            match f.severity {
                Severity::Critical => critical += 1,
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Low => low += 1,
            }
        }
        (critical, high, medium, low)
    }
}

/// Run the scanner
pub async fn run(config: &ScanConfig) -> anyhow::Result<ScanResults> {
    use colored::*;

    // Collect Solidity files
    let files = collect_sol_files(&config.path, config.foundry)?;
    println!("  📁 Found {} Solidity file(s)", files.len());

    let start = std::time::Instant::now();
    let mut all_findings = Vec::new();

    for file in &files {
        println!("  🔍 Scanning {}...", file.display());
        let source = std::fs::read_to_string(file)?;

        // Pattern-based detection
        let pattern_findings = crate::detectors::run_pattern_scan(&source, config.sarcasm);
        all_findings.extend(pattern_findings);

        // LLM-based analysis (if configured)
        if config.llm_provider != "none" {
            match crate::llm::analyze(&source, &config.llm_provider, &config.model).await {
                Ok(llm_findings) => all_findings.extend(llm_findings),
                Err(e) => println!("  {} LLM analysis failed: {}", "⚠️".yellow(), e),
            }
        }
    }

    // Filter by severity
    let min_severity = Severity::from_str(&config.min_severity);
    all_findings.retain(|f| f.severity >= min_severity);

    let duration = start.elapsed();
    let results = ScanResults {
        findings: all_findings,
        contracts_scanned: files.len(),
        scan_duration_ms: duration.as_millis() as u64,
        llm_used: config.llm_provider.clone(),
    };

    // Print summary
    let (c, h, m, l) = results.count_by_severity();
    println!("\n{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".dimmed());
    println!(
        "  Summary: {} issues found ({}, {}, {}, {})",
        results.findings.len(),
        format!("{} critical", c).red().bold(),
        format!("{} high", h).red(),
        format!("{} medium", m).yellow(),
        format!("{} low", l).blue()
    );

    // Generate report
    if let Some(output_path) = &config.output {
        crate::report::generate(&results, output_path, &config.format)?;
        println!("  📄 Report saved to: {}", output_path.display());
    }

    Ok(results)
}

fn collect_sol_files(path: &PathBuf, foundry: bool) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let scan_path = if foundry && path.join("src").exists() {
        path.join("src")
    } else if foundry && path.join("contracts").exists() {
        path.join("contracts")
    } else {
        path.clone()
    };

    if scan_path.is_file() {
        files.push(scan_path);
    } else {
        for entry in walkdir::WalkDir::new(&scan_path)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let p = entry.path();
            if p.extension().map_or(false, |ext| ext == "sol") {
                files.push(p.to_path_buf());
            }
        }
    }

    Ok(files)
}
