import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen
from pydantic import BaseModel, Field
from ollama import chat
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm
from rich.syntax import Syntax
from rich.table import Table

console = Console()

MODEL_NAME = "qwen2.5-coder:14b"
OLLAMA_HEALTH_URL = "http://127.0.0.1:11434/api/tags"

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
    extra_rules: list[str] = Field(default_factory=list)

SEMGREP_SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

SEVERITY_PRIORITY = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "NONE": 4,
}

DEFAULT_ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM"}

LOG_STYLES = {
    "INFO": "green",
    "WARN": "yellow",
    "ERROR": "red",
    "CRITICAL": "bold red",
}

SEVERITY_STYLES = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "NONE": "green",
}

EXTENSION_TO_LEXER = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".go": "go",
    ".php": "php",
    ".rb": "ruby",
    ".cs": "csharp",
    ".c": "c",
    ".cpp": "cpp",
    ".html": "html",
    ".sql": "sql",
}

AI_SYSTEM_PROMPT = """You are a senior Application Security engineer triaging SAST (Semgrep) findings.
Your job is to verify whether the flagged code contains a real security vulnerability or is a false positive.

Rules:
- Base your decision strictly on the provided code context, not blindly on the Semgrep rule name (Semgrep can misidentify libraries or flag safe patterns).
- Set is_vulnerable to False and severity to "NONE" if the code is safe or a false positive.
- For function_name, return the enclosing function/method/handler name, or "<module>" if top-level code.
- In explanation, clearly explain the root cause and security impact (defensive analysis only).
- If vulnerable, provide a clean, secure fixed_version of the affected function or code block; otherwise set fixed_version to null.
"""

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


def get_base_dir(target_path: str) -> Path:
    target = Path(target_path).resolve()
    return target.parent if target.is_file() else target


def run_semgrep(target_path: str, config: str = "p/security-audit") -> dict:
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    work_dir = get_base_dir(target_path)
    scan_target = target.name if target.is_file() else "."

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
        raw_severity = str(extra.get("severity", "INFO")).upper()
        severity = SEMGREP_SEVERITY_MAP.get(raw_severity, raw_severity)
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


def deduplicate_findings(findings: list[SemgrepFinding]) -> list[SemgrepFinding]:
    grouped: dict[tuple[str, int], SemgrepFinding] = {}

    for f in findings:
        key = (f.file_path, f.start_line)
        if key not in grouped:
            grouped[key] = f.model_copy(deep=True)
            continue

        existing = grouped[key]
        existing.end_line = max(existing.end_line, f.end_line)

        if f.rule_id != existing.rule_id and f.rule_id not in existing.extra_rules:
            existing.extra_rules.append(f.rule_id)
            if f.message and f.message not in existing.message:
                existing.message += f"\n- [{f.rule_id.split('.')[-1]}]: {f.message}"

        for cwe in f.cwe:
            if cwe not in existing.cwe:
                existing.cwe.append(cwe)

    return list(grouped.values())


def extract_code_context(base_dir: Path, finding: SemgrepFinding, context_lines: int = 20) -> str:
    full_path = (base_dir / finding.file_path).resolve()
    if not full_path.is_file():
        raise FileNotFoundError(f"Source file not found: {full_path}")

    lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return ""

    start = max(1, finding.start_line - context_lines)
    end = min(len(lines), finding.end_line + context_lines)

    snippet: list[str] = []
    for line_num in range(start, end + 1):
        marker = ">>>" if finding.start_line <= line_num <= finding.end_line else "   "
        snippet.append(f"{marker}{line_num:4d} | {lines[line_num - 1]}")

    return "\n".join(snippet)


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
        if finding.extra_rules:
            short_rule = f"{short_rule} (+{len(finding.extra_rules)})"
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


def is_ollama_running() -> bool:
    try:
        with urlopen(OLLAMA_HEALTH_URL, timeout=1.5) as response:
            return response.status == 200
    except (URLError, TimeoutError, OSError):
        return False


def ensure_ollama_running(timeout: float = 15.0) -> subprocess.Popen | None:
    if is_ollama_running():
        return None

    # noinspection PyDeprecation
    ollama_bin = shutil.which("ollama")
    if not ollama_bin:
        raise RuntimeError(
            "Ollama is not running and 'ollama' executable was not found in PATH."
        )

    log_msg("INFO", "Ollama is not running. Starting 'ollama serve' in the background...")

    popen_kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = (
            subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        )
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen([ollama_bin, "serve"], **popen_kwargs)

    deadline = time.monotonic() + timeout
    with console.status("[bold cyan]Waiting for Ollama server to start...[/bold cyan]"):
        while time.monotonic() < deadline:
            if is_ollama_running():
                log_msg("INFO", "Ollama server is ready.")
                return proc
            if proc.poll() is not None:
                raise RuntimeError(
                    f"Ollama exited unexpectedly while starting (exit code {proc.returncode})."
                )
            time.sleep(0.5)

    raise RuntimeError(f"Ollama did not become ready within {timeout:.0f} seconds.")


def prompt_stop_ollama(ollama_proc: subprocess.Popen | None) -> None:
    if ollama_proc is None or ollama_proc.poll() is not None or not sys.stdin.isatty():
        return

    try:
        should_stop = Confirm.ask(
            "Ollama was started by this scanner. Stop it now to free VRAM/RAM?",
            default=False,
        )
    except (KeyboardInterrupt, EOFError):
        return

    if not should_stop:
        log_msg("INFO", "Leaving Ollama running in the background.")
        return

    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(ollama_proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        ollama_proc.terminate()
        try:
            ollama_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            ollama_proc.kill()

    log_msg("INFO", "Ollama server stopped.")


def analyze_with_ai(finding: SemgrepFinding, code_context: str, model: str = MODEL_NAME) -> VulnerabilityReport:
    rules = [finding.rule_id, *finding.extra_rules]
    cwe_info = ", ".join(finding.cwe) if finding.cwe else "None provided"

    user_prompt = (
        f"File: {finding.file_path}\n"
        f"Flagged lines: {finding.start_line}-{finding.end_line} (marked with >>>)\n"
        f"Semgrep severity: {finding.severity}\n"
        f"Semgrep rule(s): {', '.join(rules)}\n"
        f"Semgrep CWE hint(s): {cwe_info}\n"
        f"Semgrep message:\n{finding.message}\n\n"
        f"Code context:\n```\n{code_context}\n```"
    )

    response = chat(
        model=model,
        messages=[
            {"role": "system", "content": AI_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        format=VulnerabilityReport.model_json_schema(),
        options={"temperature": 0},
    )
    return VulnerabilityReport.model_validate_json(response.message.content)


def display_ai_report(
    finding: SemgrepFinding,
    report: VulnerabilityReport,
    index: int,
    total: int,
) -> None:
    severity = report.severity.upper()
    sev_style = SEVERITY_STYLES.get(severity, "white")

    if not report.is_vulnerable:
        title = f"[{index}/{total}] FALSE POSITIVE — {finding.file_path}:{finding.start_line}"
        body = (
            f"[bold]Function:[/bold] {escape(report.function_name)}\n"
            f"[bold]AI Verdict:[/bold] [green]Safe / False Positive[/green]\n\n"
            f"{escape(report.explanation)}"
        )
        console.print(Panel(body, title=escape(title), border_style="green"))
        return

    title = f"[{index}/{total}] {severity} — {finding.file_path}:{finding.start_line}"
    cwe_text = report.cwe_id or "N/A"
    header = (
        f"[bold]Function:[/bold] {escape(report.function_name)}\n"
        f"[bold]Severity:[/bold] [{sev_style}]{escape(severity)}[/{sev_style}]   "
        f"[bold]CWE:[/bold] [magenta]{escape(cwe_text)}[/magenta]\n\n"
        f"[bold]Explanation:[/bold]\n{escape(report.explanation)}"
    )

    renderables: list = [header]
    if report.fixed_version:
        lexer = EXTENSION_TO_LEXER.get(Path(finding.file_path).suffix.lower(), "text")
        renderables.append("\n[bold]Suggested Fix:[/bold]")
        renderables.append(
            Syntax(report.fixed_version, lexer, theme="monokai", line_numbers=True)
        )

    border = "red" if severity in {"CRITICAL", "HIGH"} else "yellow" if severity == "MEDIUM" else "cyan"
    console.print(Panel(Group(*renderables), title=escape(title), border_style=border))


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
    parser.add_argument(
        "-m",
        "--model",
        default=MODEL_NAME,
        help=f"Ollama model to use for AI triage (default: {MODEL_NAME}).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of findings to send to AI (useful for large repos).",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Run Semgrep only and skip AI analysis.",
    )
    parser.add_argument(
        "--pdf",
        action="store_true",
        help="Save the full scan report to a timestamped PDF file.",
    )
    return parser.parse_args()


def _save_pdf_report(
    *,
    target: str,
    config: str,
    model: str | None,
    raw_count: int,
    filtered_count: int,
    findings: list[SemgrepFinding],
    ai_results: list[tuple[SemgrepFinding, VulnerabilityReport]],
    ai_errors: list[tuple[SemgrepFinding, str]] | None = None,
) -> None:
    try:
        from pdf_report import export_pdf_report

        pdf_path = export_pdf_report(
            target=target,
            config=config,
            model=model,
            raw_count=raw_count,
            filtered_count=filtered_count,
            findings=findings,
            ai_results=ai_results,
            ai_errors=ai_errors,
        )
        log_msg("INFO", f"PDF report saved to: {pdf_path}")
    except ModuleNotFoundError as exc:
        log_msg(
            "ERROR",
            f"Missing dependency for PDF export ({exc.name}). Run: pip install -e .",
        )
    except Exception as exc:
        log_msg("ERROR", f"Failed to generate PDF report: {exc}")


def main() -> None:
    args = parse_args()
    try:
        log_msg("INFO", f"Starting Semgrep scan on: {args.target} (config: {args.config})")
        data = run_semgrep(args.target, config=args.config)
    except (FileNotFoundError, RuntimeError) as exc:
        log_msg("ERROR", str(exc))
        sys.exit(1)

    raw_count = len(data.get("results", []))
    filtered = filter_findings(data)
    findings = deduplicate_findings(filtered)
    log_msg(
        "INFO",
        f"Semgrep finished: {raw_count} raw, {len(filtered)} after severity filter, {len(findings)} unique locations.",
    )
    display_semgrep_table(findings)

    ai_results: list[tuple[SemgrepFinding, VulnerabilityReport]] = []
    ai_errors: list[tuple[SemgrepFinding, str]] = []
    ollama_proc: subprocess.Popen | None = None

    if not args.no_ai and findings:
        try:
            ollama_proc = ensure_ollama_running()
        except RuntimeError as exc:
            log_msg("ERROR", str(exc))
            sys.exit(1)

        to_analyze = findings[: args.limit] if args.limit and args.limit > 0 else findings
        base_dir = get_base_dir(args.target)
        total = len(to_analyze)
        confirmed = 0
        false_positives = 0

        log_msg("INFO", f"Starting AI triage for {total} finding(s) using model '{args.model}'...")

        try:
            for idx, finding in enumerate(to_analyze, start=1):
                try:
                    code_context = extract_code_context(base_dir, finding)
                    with console.status(
                        f"[bold cyan]AI analyzing ({idx}/{total}) {finding.file_path}:{finding.start_line}...[/bold cyan]"
                    ):
                        report = analyze_with_ai(finding, code_context, model=args.model)
                except Exception as exc:
                    err_text = str(exc)
                    ai_errors.append((finding, err_text))
                    log_msg(
                        "ERROR",
                        f"AI analysis failed for {finding.file_path}:{finding.start_line}: {err_text}",
                    )
                    continue

                if report.is_vulnerable:
                    confirmed += 1
                else:
                    false_positives += 1

                ai_results.append((finding, report))
                display_ai_report(finding, report, idx, total)

            log_msg(
                "INFO",
                f"AI triage finished: {confirmed} confirmed vulnerable, {false_positives} false positive(s).",
            )
        finally:
            if args.pdf:
                _save_pdf_report(
                    target=args.target,
                    config=args.config,
                    model=args.model,
                    raw_count=raw_count,
                    filtered_count=len(filtered),
                    findings=findings,
                    ai_results=ai_results,
                    ai_errors=ai_errors,
                )
            prompt_stop_ollama(ollama_proc)
    elif args.pdf:
        _save_pdf_report(
            target=args.target,
            config=args.config,
            model=None,
            raw_count=raw_count,
            filtered_count=len(filtered),
            findings=findings,
            ai_results=[],
        )


if __name__ == "__main__":
    main()
