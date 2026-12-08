import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from pydantic import BaseModel, Field
from ollama import chat
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

console = Console()

MODEL_NAME = "qwen2.5-coder:14b"

class VulnerabilityReport(BaseModel):
    function_name: str
    is_vulnerable: bool = Field(description="True only if there is a real, exploitable security threat.")
    cwe_id: str | None = Field(description="E.g., CWE-89, CWE-78, or None if the code is safe.")
    severity: str = Field(description="CRITICAL, HIGH, MEDIUM, LOW, or NONE")
    explanation: str = Field(description="Brief explanation of why the code is vulnerable and how it can be exploited.")
    fixed_version: str | None = Field(description="Fixed version of the entire function, or None.")

class SemgrepFinding(BaseModel):
    rule_id: str
    file_path: str
    start_line: int
    end_line: int
    severity: str
    message: str
    cwe: list[str] = Field(default_factory=list)
    impact: str = "UNKNOWN"
    confidence: str = "UNKNOWN"

SEVERITY_PRIORITY = {
    "CRITICAL": 0,
    "HIGH": 1,
    "ERROR": 2,
    "WARNING": 3,
    "MEDIUM": 4,
    "LOW": 5,
    "INFO": 6,
}

DEFAULT_ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "ERROR", "WARNING"}

LOG_STYLES = {
    "INFO": "green",
    "WARN": "yellow",
    "ERROR": "red",
    "CRITICAL": "bold red",
}

SEVERITY_STYLES = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "ERROR": "red",
    "WARNING": "yellow",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}

def log_msg(level: str, message: str) -> None:
    level = level.upper()
    current_time = time.strftime("%H:%M:%S")
    style = LOG_STYLES.get(level)
    safe_message = escape(str(message))

    tag = f"[{style}]\\[{level}][/{style}]" if style else f"\\[{level}]"
    msg = f"[{style}]{safe_message}[/{style}]" if level == "CRITICAL" and style else safe_message
    console.print(f"[dim]\\[{current_time}][/dim] {tag} {msg}", highlight=False)


def find_semgrep_in_wsl() -> str:
    result = subprocess.run(
        ["wsl", "bash", "-lc", 'PATH="$HOME/.local/bin:$PATH" command -v semgrep'],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    semgrep_path = result.stdout.strip()
    if result.returncode != 0 or not semgrep_path:
        raise FileNotFoundError(
            f"Semgrep was not found in WSL. Stderr: {result.stderr.strip()}"
        )
    return semgrep_path


def run_semgrep(target_path: str, config: str = "p/security-audit") -> dict:
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    if target.is_file():
        work_dir = target.parent
        scan_target = target.name
    else:
        work_dir = target
        scan_target = "."

    semgrep_bin = find_semgrep_in_wsl()
    cmd = [
        "wsl",
        semgrep_bin,
        "scan",
        "--config",
        config,
        "--json",
        scan_target,
    ]

    result = subprocess.run(
        cmd,
        cwd=work_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    if result.returncode not in (0, 1) or not result.stdout.strip():
        raise RuntimeError(
            f"Semgrep failed (exit code {result.returncode}):\n{result.stderr}"
        )

    return json.loads(result.stdout)


def filter_findings(semgrep_data: dict, allowed_severities: set[str] | None = None) -> list[SemgrepFinding]:
    allowed = {s.upper() for s in (allowed_severities or DEFAULT_ALLOWED_SEVERITIES)}
    findings: list[SemgrepFinding] = []

    for item in semgrep_data.get("results", []):
        extra = item.get("extra", {})
        severity = str(extra.get("severity", "INFO")).upper()
        if severity not in allowed:
            continue

        metadata = extra.get("metadata", {})
        raw_cwe = metadata.get("cwe", [])
        if isinstance(raw_cwe, str):
            cwe_list = [raw_cwe]
        elif isinstance(raw_cwe, list):
            cwe_list = [str(c) for c in raw_cwe]
        else:
            cwe_list = []

        findings.append(
            SemgrepFinding(
                rule_id=item.get("check_id", "unknown"),
                file_path=item.get("path", ""),
                start_line=item.get("start", {}).get("line", 1),
                end_line=item.get("end", {}).get("line", 1),
                severity=severity,
                message=extra.get("message", ""),
                cwe=cwe_list,
                impact=str(metadata.get("impact", "UNKNOWN")).upper(),
                confidence=str(metadata.get("confidence", "UNKNOWN")).upper(),
            )
        )

    findings.sort(
        key=lambda f: (SEVERITY_PRIORITY.get(f.severity, 99), f.file_path, f.start_line)
    )
    return findings


def display_semgrep_table(findings: list[SemgrepFinding]) -> None:
    if not findings:
        log_msg("INFO", "No findings matched the severity filter.")
        return

    table = Table(title="Semgrep Findings", show_lines=False)
    table.add_column("#", justify="right", style="dim", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right", no_wrap=True)
    table.add_column("Rule")
    table.add_column("CWE", style="magenta", no_wrap=True)

    for idx, finding in enumerate(findings, start=1):
        sev_style = SEVERITY_STYLES.get(finding.severity, "")
        sev_text = f"[{sev_style}]{finding.severity}[/{sev_style}]" if sev_style else finding.severity
        short_rule = finding.rule_id.split(".")[-1]
        cwe_short = finding.cwe[0].split(":")[0] if finding.cwe else "-"
        line_range = (
            f"{finding.start_line}"
            if finding.start_line == finding.end_line
            else f"{finding.start_line}-{finding.end_line}"
        )

        table.add_row(
            str(idx),
            sev_text,
            escape(finding.file_path),
            line_range,
            escape(short_rule),
            escape(cwe_short),
        )

    console.print(table)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Static vulnerability scanner powered by Semgrep and a local AI model."
    )
    parser.add_argument(
        "target",
        help="Path to the file or directory to scan.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default="p/security-audit",
        help="Semgrep ruleset/config to use (default: p/security-audit).",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    try:
        log_msg("INFO", f"Starting Semgrep scan on: {args.target} (config: {args.config})")
        data = run_semgrep(args.target, config=args.config)
    except (FileNotFoundError, RuntimeError) as exc:
        log_msg("ERROR", str(exc))
        sys.exit(1)

    raw_count = len(data.get("results", []))
    findings = filter_findings(data)
    log_msg(
        "INFO",
        f"Semgrep finished: {raw_count} raw findings, {len(findings)} kept after severity filtering.",
    )
    display_semgrep_table(findings)
