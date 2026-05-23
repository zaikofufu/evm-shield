use crate::scanner::Finding;
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct LLMRequest {
    model: String,
    messages: Vec<Message>,
    temperature: f32,
}

#[derive(Serialize, Deserialize)]
struct Message {
    role: String,
    content: String,
}

/// Analyze Solidity source code using an LLM
pub async fn analyze(source: &str, provider: &str, model: &str) -> anyhow::Result<Vec<Finding>> {
    let prompt = format!(
        r#"You are a smart contract security auditor. Analyze this Solidity code for vulnerabilities.

For each vulnerability found, return a JSON array of objects with:
- severity: "low"|"medium"|"high"|"critical"
- title: short description
- line: approximate line number
- description: detailed explanation
- fix: how to fix it
- cwe: CWE-ID if applicable
- confidence: 0.0-1.0

Only return the JSON array. No markdown, no explanation.

```solidity
{}
```"#,
        source
    );

    let findings = match provider {
        "openai" | "opengateway" => call_openai_compatible(provider, model, &prompt).await?,
        "ollama" => call_ollama(model, &prompt).await?,
        _ => return Err(anyhow::anyhow!("Unsupported LLM provider: {}", provider)),
    };

    Ok(findings)
}

async fn call_openai_compatible(provider: &str, model: &str, prompt: &str) -> anyhow::Result<Vec<Finding>> {
    let (base_url, api_key) = match provider {
        "opengateway" => (
            "https://opengateway.gitlawb.com/v1".to_string(),
            std::env::var("OPENGATEWAY_API_KEY").unwrap_or_default(),
        ),
        _ => (
            "https://api.openai.com/v1".to_string(),
            std::env::var("OPENAI_API_KEY").unwrap_or_default(),
        ),
    };

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/chat/completions", base_url))
        .header("Authorization", format!("Bearer {}", api_key))
        .json(&LLMRequest {
            model: model.to_string(),
            messages: vec![Message {
                role: "user".into(),
                content: prompt.into(),
            }],
            temperature: 0.1,
        })
        .send()
        .await?;

    let body: serde_json::Value = resp.json().await?;
    let content = body["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("[]");
    
    let findings: Vec<Finding> = serde_json::from_str(content).unwrap_or_default();
    Ok(findings)
}

async fn call_ollama(model: &str, prompt: &str) -> anyhow::Result<Vec<Finding>> {
    let client = reqwest::Client::new();
    let resp = client
        .post("http://localhost:11434/api/generate")
        .json(&serde_json::json!({
            "model": model,
            "prompt": prompt,
            "stream": false,
        }))
        .send()
        .await?;

    let body: serde_json::Value = resp.json().await?;
    let content = body["response"].as_str().unwrap_or("[]");
    
    // Try to extract JSON from response
    let json_start = content.find('[').unwrap_or(0);
    let json_end = content.rfind(']').map(|i| i + 1).unwrap_or(content.len());
    let json_str = &content[json_start..json_end];
    
    let findings: Vec<Finding> = serde_json::from_str(json_str).unwrap_or_default();
    Ok(findings)
}
