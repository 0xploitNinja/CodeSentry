<p align="center">
  <h1 align="center">CodeSentry</h1>
  <p align="center"><b>AI-Powered Secure Code Review Framework</b></p>
  <p align="center">By <a href="https://github.com/0xploitNinja">0xploitNinja</a></p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9+-blue?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License">
  <img src="https://img.shields.io/badge/OWASP-Top%2010-red?style=flat-square" alt="OWASP">
  <img src="https://img.shields.io/badge/ASVS-5.0-orange?style=flat-square" alt="ASVS">
  <img src="https://img.shields.io/badge/AI-Multi--Provider-purple?style=flat-square" alt="AI">
</p>

---

CodeSentry scans codebases for security vulnerabilities using a **two-pass architecture** — fast regex-based static analysis followed by AI-powered deep validation — and maps every finding to industry security standards. It generates professional, interactive HTML reports with remediation guidance.

## How It Works

```
┌─────────────────────────────────────────────────────────────┐
│                     CodeSentry Pipeline                     │
├─────────────┬───────────────────────┬───────────────────────┤
│  Pass 1     │  Pass 2a              │  Pass 2b              │
│  Static     │  AI Triage            │  AI Deep Validation   │
│  Analysis   │  (unflagged files)    │  (flagged files)      │
├─────────────┼───────────────────────┼───────────────────────┤
│ 35+ regex   │ Scans high-risk files │ Confirms or rejects   │
│ rules catch │ the static scanner    │ static findings as    │
│ common      │ missed — finds logic  │ true/false positives  │
│ vulns in    │ flaws, auth bypasses, │ + discovers new vulns │
│ seconds     │ data flow issues      │ in context            │
└─────────────┴───────────────────────┴───────────────────────┘
                              │
                              ▼
                   Interactive HTML Report
                 (search, filter, collapsible)
```

## Standards Coverage

| Standard | Scope |
|----------|-------|
| **OWASP Top 10 2021** | Web application vulnerabilities (A01-A10) |
| **OWASP Mobile Top 10** | Mobile application vulnerabilities (M01-M10) |
| **OWASP Top 10 for LLM/AI** | AI/ML application vulnerabilities (LLM01-LLM10) |
| **ASVS 5.0** | Application Security Verification Standard (17 chapters) |
| **MASVS** | Mobile Application Security Verification Standard |
| **AISVS** | AI Security Verification Standard |

> Standards are **context-aware** — CodeSentry detects whether your code is web, mobile, or AI and only shows the relevant standards in the report.

## Features

- **Two-Pass AI Architecture** — Static scan + AI triage on unflagged files + AI deep validation on flagged files
- **False Positive Removal** — AI rejects static findings that aren't actually dangerous in context
- **Multi-Provider AI** — Anthropic, OpenAI, Google Gemini, Mistral, Ollama, any OpenAI-compatible endpoint
- **Remote Repo Support** — Scan GitHub, GitLab, Bitbucket repos directly (public or private)
- **Interactive Dark-Themed Reports** — Search, severity/category filters, collapsible findings, compliance gauge
- **CI/CD Ready** — JSON export + `--fail-on` flag to break builds on critical findings
- **35+ Security Rules** — Injection, XSS, SSRF, hardcoded secrets, prompt injection, insecure deserialization, weak crypto, and more
- **Context-Aware** — Only shows findings and standards relevant to the code type (web/mobile/AI)
- **`.env` Support** — Store API keys locally, auto-loaded, never committed

## Quick Start

```bash
git clone https://github.com/0xploitNinja/CodeSentry.git
cd CodeSentry

# Static analysis only (no dependencies needed)
python3 codesentry.py scan --target /path/to/code --no-ai

# With AI analysis
python3 -m venv venv
source venv/bin/activate
pip install openai   # or: anthropic, google-generativeai, mistralai, ollama

# Set up your API key (one time)
echo 'CODESENTRY_AI_PROVIDER=openai' > .env
echo 'CODESENTRY_AI_KEY=your-key-here' >> .env

# Scan with AI
python3 codesentry.py scan --target /path/to/code
```

## Usage

### Local Scan

```bash
python3 codesentry.py scan --target ./src --no-ai
python3 codesentry.py scan --target ./src --ai-provider openai --ai-key <KEY>
```

### Remote Repositories

```bash
# Public repo
python3 codesentry.py scan --target https://github.com/org/repo --no-ai

# Private repo
python3 codesentry.py scan --target https://github.com/org/repo --token <PAT>

# Specific branch
python3 codesentry.py scan --target https://github.com/org/repo --branch develop

# Sub-directory only
python3 codesentry.py scan --target https://github.com/org/repo --path src/api
```

### AI Providers

```bash
# Anthropic Claude
python3 codesentry.py scan --target ./src --ai-provider anthropic

# OpenAI GPT-4
python3 codesentry.py scan --target ./src --ai-provider openai

# Google Gemini
python3 codesentry.py scan --target ./src --ai-provider gemini

# Mistral
python3 codesentry.py scan --target ./src --ai-provider mistral

# Ollama (local, free, no key)
python3 codesentry.py scan --target ./src --ai-provider ollama
```

### Filtering & Output

```bash
# Filter by severity
python3 codesentry.py scan --target ./src --severity critical,high

# Filter by standard
python3 codesentry.py scan --target ./src --standard owasp_web,asvs

# Exclude directories
python3 codesentry.py scan --target ./src --exclude "tests/,docs/"

# Output formats
python3 codesentry.py scan --target ./src --format html,json

# CI/CD: fail on critical or high
python3 codesentry.py scan --target ./src --fail-on critical,high
```

### Environment Variables (`.env` file)

Create a `.env` file in the CodeSentry directory. It's **auto-loaded** on every scan — no need to pass keys as flags:

```bash
nano .env
```

```env
# Required for AI analysis
CODESENTRY_AI_PROVIDER=openai
CODESENTRY_AI_KEY=your-api-key-here

# Optional: for scanning private repos
CODESENTRY_TOKEN=your-github-pat-here
```

Then just run without any key flags:

```bash
python3 codesentry.py scan --target https://github.com/org/repo
```

The `.env` file is in `.gitignore` — it will never be committed or pushed.

You can also export keys directly if you prefer:

```bash
export OPENAI_API_KEY=your-key
export ANTHROPIC_API_KEY=your-key
export GOOGLE_API_KEY=your-key
```

## Report

The interactive HTML report includes:

- **Compliance Gauge** — Secure code percentage with color-coded ring
- **Severity Distribution** — Horizontal stacked bar with legend
- **Top Vulnerability Categories** — Most common finding types
- **Standards Compliance** — Pass/fail tables for OWASP/ASVS/MASVS/AISVS (context-aware)
- **Detailed Findings** — Collapsible cards with:
  - Finding ID (`CS-0001`), severity badge, CWE
  - Attribute/value table with standard mappings
  - Description, Impact, Vulnerable Code, Remediation, Secure Code Example
  - Remediation Verification
- **Search & Filter** — Real-time search + severity/category dropdowns
- **Dark hacker-pro theme** — Professional, minimal, print-friendly

Reports are saved to `reports/` by default.

## Project Structure

```
CodeSentry/
├── codesentry.py          # CLI + two-pass AI orchestration
├── scanner.py             # Static analysis engine
├── rules.py               # 35+ security rules (ASVS 5.0 mapped)
├── ai_analyzer.py         # Two-pass AI: triage + deep validation
├── repo_handler.py        # GitHub/GitLab/Bitbucket cloning
├── report_generator.py    # Interactive dark-themed HTML reports
├── requirements.txt       # Python dependencies
├── .gitignore
├── LICENSE
└── README.md
```

## Supported Languages

Python, JavaScript, TypeScript, Java, Kotlin, Swift, Objective-C, C#, Go, Ruby, PHP

## Disclaimer

CodeSentry is a static analysis and AI-assisted review tool. It catches common vulnerabilities and maps them to security standards, but it is **not a replacement** for manual penetration testing, DAST, or a commercial SAST solution. Use it as a fast first pass in your security workflow.

## License

[MIT License](LICENSE)

---

<p align="center">Built by <b>0xploitNinja</b></p>
