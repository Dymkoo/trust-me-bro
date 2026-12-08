# TrustMeBro

> *"Trust me, bro, the code is secure."* — Local AI-assisted SAST vulnerability scanner combining **Semgrep** and **Ollama**.

## Overview

TrustMeBro combines fast static analysis with local LLM verification:

1. **Semgrep scan** (via WSL on Windows) locates potential security issues across source code.
2. **Filtering & deduplication** normalizes severities (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`), drops `LOW`-severity noise by default (unless `--include-low` is passed), and merges overlapping findings on the same line.
3. **Code context extraction** reads surrounding lines directly from disk (language-agnostic: Python, JS/TS, Java, Terraform, etc.).
4. **Local AI triage** sends each finding and its code context to Ollama (`qwen2.5-coder:14b` by default) using Pydantic structured outputs to classify it as `VULNERABLE`, `NEEDS REVIEW`, or `FALSE POSITIVE`, explain the root cause, and suggest a fix.

If Ollama is not running, the scanner starts Ollama server automatically in the background and prompts whether to stop it when finished.

## Requirements

- Python 3.10+
- Windows + WSL with `semgrep` installed (`pipx install semgrep`)
- [Ollama](https://ollama.com/) with a local coding model (default: `ollama pull qwen2.5-coder:14b`)

Install the package in editable mode (registers the `trustmebro` CLI command):

```bash
pip install -e .
```

## Usage

Scan a single file using the default rulesets (`p/default`, `p/owasp-top-ten`, `p/security-audit`):

```bash
trustmebro vuln_app.py
```
Override the default Semgrep rulesets (for example, scan using only `p/default`):

```bash
trustmebro vuln_app.py -c p/default
```

Preview Semgrep findings only on a large repo without running AI:

```bash
trustmebro C:\Projects\juice-shop --no-ai
```

Run AI triage on the top N findings and export a PDF report:

```bash
trustmebro C:\Projects\juice-shop --limit 5 --pdf
```

### Options

| Flag | Description | Default |
| --- | --- | --- |
| `target` | Path to a file or directory to scan | *(required)* |
| `-c`, `--config` | Semgrep ruleset/config (repeatable) | `p/default`, `p/owasp-top-ten`, `p/security-audit` |
| `-m`, `--model` | Ollama model for AI triage | `qwen2.5-coder:14b` |
| `--limit` | Max number of findings sent to AI | unlimited |
| `--include-tests` | Include test/spec directories (excluded by default) | `false` |
| `--include-low` | Include `LOW` severity findings (excluded by default) | `false` |
| `--no-ai` | Run Semgrep only and skip AI analysis | `false` |
| `--pdf` | Export report to `trustmebro_report_<timestamp>.pdf` | `false` |
