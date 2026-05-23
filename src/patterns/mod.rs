/// Known vulnerability patterns database

pub struct VulnPattern {
    pub name: &'static str,
    pub description: &'static str,
    pub cwe: &'static str,
}

pub const PATTERNS: &[VulnPattern] = &[
    VulnPattern { name: "reentrancy", description: "External call before state update", cwe: "CWE-841" },
    VulnPattern { name: "tx.origin", description: "tx.origin used for authentication", cwe: "CWE-477" },
    VulnPattern { name: "unchecked-call", description: "Low-level call return value ignored", cwe: "CWE-252" },
    VulnPattern { name: "delegatecall", description: "Delegatecall to user-controlled address", cwe: "CWE-829" },
    VulnPattern { name: "access-control", description: "Missing access control on critical function", cwe: "CWE-284" },
    VulnPattern { name: "integer-overflow", description: "Arithmetic without SafeMath (pre-0.8.0)", cwe: "CWE-190" },
    VulnPattern { name: "front-running", description: "Transaction ordering dependency", cwe: "CWE-362" },
    VulnPattern { name: "oracle-manipulation", description: "Price oracle can be manipulated", cwe: "CWE-682" },
    VulnPattern { name: "dos-unbounded", description: "Unbounded loop causing denial of service", cwe: "CWE-400" },
    VulnPattern { name: "timestamp-dependence", description: "Block timestamp used for critical logic", cwe: "CWE-367" },
    VulnPattern { name: "storage-collision", description: "Proxy storage layout collision", cwe: "CWE-131" },
    VulnPattern { name: "uninitialized-proxy", description: "Uninitialized implementation contract", cwe: "CWE-908" },
];

pub fn count() -> usize {
    PATTERNS.len()
}
