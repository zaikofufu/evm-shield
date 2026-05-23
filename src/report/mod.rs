use crate::scanner::ScanResults;
use std::path::PathBuf;

/// Generate a report in the specified format
pub fn generate(results: &ScanResults, output: &PathBuf, format: &str) -> anyhow::Result<()> {
    match format {
        "json" => generate_json(results, output),
        "markdown" | "md" => generate_markdown(results, output),
        "html" => generate_html(results, output),
        _ => Err(anyhow::anyhow!("Unsupported format: {}", format)),
    }
}

fn generate_json(results: &ScanResults, output: &PathBuf) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(results)?;
    std::fs::write(output, json)?;
    Ok(())
}

fn generate_markdown(results: &ScanResults, output: &PathBuf) -> anyhow::Result<()> {
    let (c, h, m, l) = results.count_by_severity();
    let mut md = String::new();
    
    md.push_str("# 🛡️ evm-shield Security Report\n\n");
    md.push_str(&format!("**Contracts scanned:** {}\n", results.contracts_scanned));
    md.push_str(&format!("**Findings:** {} ({} critical, {} high, {} medium, {} low)\n", 
        results.findings.len(), c, h, m, l));
    md.push_str(&format!("**Scan time:** {}ms\n", results.scan_duration_ms));
    md.push_str(&format!("**LLM used:** {}\n\n", results.llm_used));
    
    for finding in &results.findings {
        md.push_str(&format!("## {} {} — {}\n\n", 
            finding.severity.emoji(), 
            format!("{:?}", finding.severity).to_uppercase(),
            finding.title));
        
        if let Some(line) = finding.line {
            md.push_str(&format!("**Line:** {}\n\n", line));
        }
        
        md.push_str(&format!("{}\n\n", finding.description));
        md.push_str(&format!("**Fix:** {}\n\n", finding.fix));
        
        if let Some(sarcasm) = &finding.sarcasm {
            md.push_str(&format!("> *{}*\n\n", sarcasm));
        }
        
        md.push_str("---\n\n");
    }
    
    std::fs::write(output, md)?;
    Ok(())
}

fn generate_html(results: &ScanResults, output: &PathBuf) -> anyhow::Result<()> {
    let (c, h, m, l) = results.count_by_severity();
    let mut html = String::new();
    
    html.push_str(r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>evm-shield Report</title>
<style>
body{font-family:system-ui;max-width:900px;margin:0 auto;padding:20px;background:#0d1117;color:#c9d1d9}
h1{color:#58a6ff}h2{margin-top:30px}
.critical{border-left:4px solid #f85149;padding:15px;margin:15px 0;background:#161b22;border-radius:8px}
.high{border-left:4px solid #f0883e;padding:15px;margin:15px 0;background:#161b22;border-radius:8px}
.medium{border-left:4px solid #d29922;padding:15px;margin:15px 0;background:#161b22;border-radius:8px}
.low{border-left:4px solid #58a6ff;padding:15px;margin:15px 0;background:#161b22;border-radius:8px}
.fix{background:#1f2937;padding:10px;border-radius:5px;margin:10px 0}
.sarcasm{color:#8b949e;font-style:italic}
.stats{display:flex;gap:20px;margin:20px 0}
.stat{padding:15px 25px;border-radius:10px;text-align:center;font-weight:bold}
</style></head><body>"#);
    
    html.push_str(&format!(r#"<h1>🛡️ evm-shield Security Report</h1>
<div class="stats">
<div class="stat" style="background:#f8514933">💀 {}<br>Critical</div>
<div class="stat" style="background:#f0883e33">🔥 {}<br>High</div>
<div class="stat" style="background:#d2992233">⚠️ {}<br>Medium</div>
<div class="stat" style="background:#58a6ff33">ℹ️ {}<br>Low</div>
</div>
<p>Contracts scanned: {} | Scan time: {}ms | LLM: {}</p><hr>"#, c, h, m, l, results.contracts_scanned, results.scan_duration_ms, results.llm_used));
    
    for finding in &results.findings {
        let sev = format!("{:?}", finding.severity).to_lowercase();
        html.push_str(&format!(r#"<div class="{}">
<h3>{} {}</h3>"#, sev, finding.severity.emoji(), finding.title));
        
        if let Some(line) = finding.line {
            html.push_str(&format!("<p><strong>Line:</strong> {}</p>", line));
        }
        
        html.push_str(&format!("<p>{}</p>", finding.description));
        html.push_str(&format!("<div class='fix'><strong>Fix:</strong> <code>{}</code></div>", finding.fix));
        
        if let Some(sarcasm) = &finding.sarcasm {
            html.push_str(&format!("<p class='sarcasm'>{}</p>", sarcasm));
        }
        
        html.push_str("</div>");
    }
    
    html.push_str("</body></html>");
    std::fs::write(output, html)?;
    Ok(())
}
