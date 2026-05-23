<p align="center">
  <img src="https://raw.githubusercontent.com/zaikofufu/evm-shield/main/assets/banner.png" width="600" alt="evm-shield"/>
</p>

<h1 align="center">evm-shield 🛡️</h1>

<p align="center">
  <b>Because your Solidity code is definitely secure and has never been exploited.</b><br/>
  <i>...right?</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-000000?style=flat&logo=rust&logoColor=white" />
  <img src="https://img.shields.io/badge/Solidity-363636?style=flat&logo=solidity&logoColor=white" />
  <img src="https://img.shields.io/badge/OpenAI-412991?style=flat&logo=openai&logoColor=white" />
  <img src="https://img.shields.io/badge/Foundry-000000?style=flat&logo=foundry&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-green" />
</p>

---

## What is this?

**evm-shield** is an AI-powered smart contract security scanner that uses LLMs to find vulnerabilities your "best practices" checklist missed. Because apparently, reading the Consensys best practices once doesn't make you a security auditor.

It scans your Solidity code, feeds it to an AI that actually understands reentrancy (unlike your junior dev), and gives you a detailed report explaining exactly how your contract will get drained on mainnet.

## Why should I care?

Because the blockchain doesn't have an `undo` button.

| Feature | Description |
|---------|-------------|
| 🧠 **AI-Powered Analysis** | GPT-4/Claude/local LLMs analyze your code like a paranoid auditor who's seen too many hacks |
| 🔍 **Pattern Detection** | Classic vulns: reentrancy, integer overflow, unchecked calls, tx.origin, the whole family |
| 🏗️ **Foundry Integration** | Scan contracts in your Foundry project without touching your build pipeline |
| 📊 **Sarcastic Reports** | Beautiful HTML/JSON reports that roast your code while explaining the fix |
| 🦀 **Written in Rust** | Because if it's not memory-safe, what's the point of security tooling? |
| 🤖 **Multi-LLM Support** | OpenAI, Anthropic, Ollama (local), OpenGateway — pick your poison |

## Installation

```bash
# If you have Rust installed (you should)
cargo install evm-shield

# Or build from source for the "I read the code" experience
git clone https://github.com/zaikofufu/evm-shield.git
cd evm-shield
cargo build --release
```

## Quick Start

```bash
# Scan a single contract
evm-shield scan contracts/Vault.sol

# Scan an entire Foundry project
evm-shield scan . --foundry

# Scan with a specific LLM
evm-shield scan contracts/ --llm openai --model gpt-4o

# Scan with local Ollama (free, no API key, runs on your potato laptop)
evm-shield scan contracts/ --llm ollama --model deepseek-coder

# Generate HTML report
evm-shield scan contracts/ --output report.html --format html

# Scan and add to CI pipeline (because you actually have CI... right?)
evm-shield scan contracts/ --severity high --ci
```

## Configuration

Create `evm-shield.toml` in your project root:

```toml
[scanner]
# Which LLM to use (openai | anthropic | ollama | opengateway)
llm = "openai"

# Model name
model = "gpt-4o"

# Minimum severity to report (low | medium | high | critical)
min_severity = "medium"

# Enable Foundry integration
foundry = true

[llm.openai]
api_key = "sk-..."  # or set OPENAI_API_KEY env var

[llm.ollama]
url = "http://localhost:11434"

[llm.opengateway]
url = "https://opengateway.gitlawb.com/v1"
api_key = "ogw_..."  # Free LLM inference, because why pay for security?

[output]
format = "html"  # html | json | markdown
include_fixes = true
include_sarcasm = true  # set to false if you're boring
```

## What it catches

```
┌─────────────────────────────────────────────────────────┐
│  evm-shield detects the classics you forgot about:      │
│                                                         │
│  ⚠️  Reentrancy (the DAO killer)                        │
│  ⚠️  Integer overflow/underflow (pre-0.8.0 survivors)   │
│  ⚠️  Unchecked low-level calls (.call, .delegatecall)   │
│  ⚠️  tx.origin authentication (seriously, in 2026?)     │
│  ⚠️  Access control missing (public _withdraw lol)      │
│  ⚠️  Front-running vulnerabilities (MEV sandwich)       │
│  ⚠️  Oracle manipulation (flash loan goes brrr)         │
│  ⚠️  Denial of service patterns (unbounded loops)       │
│  ⚠️  Timestamp dependence (miner says hi)               │
│  ⚠️  Delegatecall injection                             │
│  ⚠️  Storage collision in proxies                       │
│  ⚠️  Unprotected initializer                            │
│  ⚠️  Centralization risks (admin key = trust me bro)    │
│  ⚠️  ERC-20 implementation bugs                         │
│  ⚠️  Flash loan attack vectors                          │
│                                                         │
│  ...and more. Your code is a treasure trove of         │
│  "learning opportunities."                              │
└─────────────────────────────────────────────────────────┘
```

## Example Output

```
$ evm-shield scan contracts/Vault.sol

🛡️  evm-shield v0.1.0 — Scanning contracts/Vault.sol
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  [CRITICAL] Line 47: Reentrancy in withdraw()
  │
  │  You're updating state AFTER an external call.
  │  This is literally how The DAO got hacked.
  │  In 2016. A decade ago. Come on.
  │
  │  Fix: Use ReentrancyGuard or checks-effects-interactions.
  │  Or just accept that your users' funds are community property.

  [HIGH] Line 89: Unchecked .call{value: amount}("")
  │
  │  The return value of this call is ignored.
  │  If it fails, your contract won't know.
  │  Your contract is an ostrich with its head in the sand.
  │
  │  Fix: require(success, "Transfer failed");

  [MEDIUM] Line 103: tx.origin == owner
  │
  │  Using tx.origin for auth? In this economy?
  │  Any phishing contract can drain this in one transaction.
  │
  │  Fix: Use msg.sender. It's right there. It's free.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Summary: 3 issues found (1 critical, 1 high, 1 medium)
  Estimated time to exploit: about 5 minutes
  Recommendation: Do NOT deploy this. Please.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

## CI/CD Integration

Add to your GitHub Actions:

```yaml
- name: Security Scan
  run: |
    cargo install evm-shield
    evm-shield scan contracts/ --ci --severity high
```

If it finds critical issues, it fails the build. Because someone has to stop you.

## Supported LLMs

| LLM | Cost | Speed | Roast Quality |
|-----|------|-------|---------------|
| GPT-4o | 💸💸💸 | ⚡⚡ | 🌶️🌶️🌶️ |
| Claude 3.5 | 💸💸 | ⚡⚡ | 🌶️🌶️🌶️🌶️ |
| Ollama (local) | Free | ⚡ | 🌶️🌶️ |
| OpenGateway | Free* | ⚡⚡ | 🌶️🌶️🌶️ |

*Free during partnership window. Like your contract's security, this won't last forever.

## Why Rust?

Because:

1. **Speed** — Scanning 1000 contracts shouldn't take longer than your coffee break
2. **Memory safety** — The tool that finds security bugs shouldn't have security bugs
3. **CLI ergonomics** — `clap` makes argument parsing painless
4. **Ecosystem** — `solang-parser`, `reqwest`, `serde` — the holy trinity
5. **Resume-driven development** — Let's be honest, this is why we all use Rust

## Contributing

PRs welcome. Especially if you:

- Find a vuln pattern we missed (and can prove it with a PoC)
- Improve the AI prompts (make them more sarcastic)
- Add support for Vyper (lol)
- Write tests (you know, that thing you keep postponing)

```bash
git clone https://github.com/zaikofufu/evm-shield.git
cd evm-shield
cargo test
cargo clippy  # if clippy is happy, nobody is
```

## Disclaimer

This tool uses AI to find vulnerabilities. AI is not perfect. It will miss things. It will sometimes cry wolf. It is NOT a substitute for a professional audit.

If you deploy a contract protected only by this tool and get drained, that's on you. We told you so. It's literally in this disclaimer.

Use this as a **first line of defense**, not your only one. Like a seatbelt — it helps, but don't drive into a wall.

## License

MIT — Do whatever you want. If your contract gets hacked, don't blame us. If it doesn't, you're welcome.

---

<p align="center">
  <b>Stop shipping unaudited contracts.</b><br/>
  <i>Or don't. More content for <a href="https://rekt.news">rekt.news</a>.</i>
</p>
