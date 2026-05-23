use crate::scanner::{Finding, Severity};
use regex::Regex;

/// Run pattern-based vulnerability detection
pub fn run_pattern_scan(source: &str, sarcasm: bool) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Reentrancy: external call before state update
    let re = Regex::new(r"\.call\{value:.*\}.*\n.*(?:balances|withdrawn|balance)").unwrap();
    for m in re.find_iter(source) {
        let line = source[..m.start()].lines().count();
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Reentrancy in external call".into(),
            line: Some(line),
            description: "External call made before state variable update. Classic reentrancy pattern.".into(),
            fix: "Use ReentrancyGuard or follow checks-effects-interactions pattern.".into(),
            sarcasm: if sarcasm { Some("This is literally how The DAO got hacked. In 2016. A decade ago. Come on.".into()) } else { None },
            cwe: Some("CWE-841".into()),
            confidence: 0.85,
        });
    }

    // tx.origin authentication
    let re = Regex::new(r"tx\.origin\s*==").unwrap();
    for m in re.find_iter(source) {
        let line = source[..m.start()].lines().count();
        findings.push(Finding {
            severity: Severity::High,
            title: "tx.origin used for authentication".into(),
            line: Some(line),
            description: "Using tx.origin for auth allows phishing attacks via malicious contracts.".into(),
            fix: "Use msg.sender instead. It's right there. It's free.".into(),
            sarcasm: if sarcasm { Some("Using tx.origin for auth? In this economy?".into()) } else { None },
            cwe: Some("CWE-477".into()),
            confidence: 0.95,
        });
    }

    // Unchecked low-level call
    let re = Regex::new(r"\.call\{value:.*\}\([^)]*\)\s*;").unwrap();
    for m in re.find_iter(source) {
        let line = source[..m.start()].lines().count();
        if !source[m.end()..].starts_with("require") && !source[m.end()..].starts_with("if") {
            findings.push(Finding {
                severity: Severity::High,
                title: "Unchecked low-level call return value".into(),
                line: Some(line),
                description: "Return value of .call() is ignored. If it fails silently, your contract won't know.".into(),
                fix: "require(success, \"Transfer failed\");".into(),
                sarcasm: if sarcasm { Some("Your contract is an ostrich with its head in the sand.".into()) } else { None },
                cwe: Some("CWE-252".into()),
                confidence: 0.90,
            });
        }
    }

    // delegatecall to user input
    let re = Regex::new(r"\.delegatecall\(").unwrap();
    for m in re.find_iter(source) {
        let line = source[..m.start()].lines().count();
        findings.push(Finding {
            severity: Severity::Critical,
            title: "Delegatecall usage detected".into(),
            line: Some(line),
            description: "delegatecall executes in the caller's context. If target is controllable, attacker owns your contract.".into(),
            fix: "Ensure delegatecall target is immutable or access-controlled.".into(),
            sarcasm: if sarcasm { Some("Giving strangers the keys to your house? Bold strategy.".into()) } else { None },
            cwe: Some("CWE-829".into()),
            confidence: 0.70,
        });
    }

    // Missing access control on critical functions
    let re = Regex::new(r"function\s+(withdraw|transfer|mint|burn|pause|upgrade|selfdestruct|destroy)\b[^{]*\{").unwrap();
    for m in re.find_iter(source) {
        let func_text = m.as_str();
        if !func_text.contains("onlyOwner") && !func_text.contains("require(msg.sender") && !func_text.contains("modifier") {
            let line = source[..m.start()].lines().count();
            findings.push(Finding {
                severity: Severity::Critical,
                title: format!("Missing access control on {}", 
                    Regex::new(r"function\s+(\w+)").unwrap()
                        .captures(func_text)
                        .map(|c| c[1].to_string())
                        .unwrap_or("critical function".into())
                ),
                line: Some(line),
                description: "Critical function has no access control. Anyone can call it.".into(),
                fix: "Add onlyOwner modifier or require(msg.sender == owner).".into(),
                sarcasm: if sarcasm { Some("public _withdraw? Ah yes, community funds.".into()) } else { None },
                cwe: Some("CWE-284".into()),
                confidence: 0.80,
            });
        }
    }

    findings
}
