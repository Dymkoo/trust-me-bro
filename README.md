# TrustMeBro

> *"Trust me, bro, the code is secure."* — Local AI-assisted SAST vulnerability scanner combining **Semgrep** and **Ollama**.

## Overview

TrustMeBro runs static analysis with Semgrep to quickly locate potential security issues across source code, filters out low-severity noise, and prepares high-signal findings for deeper triage and remediation analysis with a local LLM (`qwen2.5-coder:14b` via Ollama).

*Status: Work in Progress (Semgrep scan, filtering, and Rich CLI reporting are implemented; local AI triage is next).*

## Requirements

- Python 3.10+
- Windows + WSL with `semgrep` installed (`pipx install semgrep`)
- [Ollama](https://ollama.com/) with `qwen2.5-coder:14b` (for the AI analysis stage)

Install Python dependencies:

```bash
pip install -r req.txt
```

## Usage

Scan a single file (e.g., the included test target):

```bash
python scanner.py vuln_app.py -c p/default
```

Scan an entire directory with a custom Semgrep ruleset:

```bash
python scanner.py /path/to/project -c p/security-audit
```

## Roadmap

- [x] Run Semgrep via WSL from Windows and parse JSON output
- [x] Filter and sort findings by severity (`ERROR` / `WARNING` / `HIGH` / `CRITICAL`)
- [x] CLI interface (`argparse`) and `rich` findings table
- [ ] Extract surrounding code context for each finding (language-agnostic)
- [ ] Local AI triage & fix suggestions via Ollama (`VulnerabilityReport` structured output)
- [ ] Benchmark against intentionally vulnerable apps (e.g., OWASP Juice Shop)
