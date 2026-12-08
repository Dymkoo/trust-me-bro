import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Literal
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
DEFAULT_SEMGREP_CONFIGS = ["p/default", "p/owasp-top-ten", "p/security-audit"]
DEFAULT_EXCLUDES = [
    "node_modules",
    "dist",
    "build",
    "vendor",
    "test",
    "tests",
    "cypress",
    "*.spec.*",
    "*.test.*",
]


class VulnerabilityReport(BaseModel):
    function_name: str = Field(
        description="Enclosing function, method, or route handler name, or '<module>' for top-level/template code."
    )
    verdict: Literal["VULNERABLE", "NEEDS_REVIEW", "FALSE_POSITIVE"] = Field(
        description=(
            "VULNERABLE if clearly exploitable in the provided code; "
            "NEEDS_REVIEW if safety depends on an unseen external helper/validator not shown in the snippet; "
            "FALSE_POSITIVE only if demonstrably safe from the visible code."
        )
    )
    cwe_id: str | None = Field(
        description="Single CWE identifier such as 'CWE-89' or 'CWE-79', or null if FALSE_POSITIVE."
    )
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"] = Field(
        description="Must match the Semgrep table severity for VULNERABLE/NEEDS_REVIEW, or 'NONE' if FALSE_POSITIVE."
    )
    explanation: str = Field(
        description="Concise technical root-cause analysis and security impact (2-4 sentences, defensive only)."
    )
    fixed_version: str | None = Field(
        description=(
            "REQUIRED (must NOT be null) when verdict is VULNERABLE. "
            "RAW source code or config snippet only for the fixed function, template, or config entry "
            "(e.g., replacing hardcoded secrets with environment variable placeholders). "
            "Do NOT include markdown fences (```), prose, or '// ... existing code ...' placeholders. "
            "Set to null only if FALSE_POSITIVE (or if NEEDS_REVIEW has no clear patch)."
        )
    )

    @property
    def is_vulnerable(self) -> bool:
        return self.verdict == "VULNERABLE"


class SemgrepFinding(BaseModel):
    rule_id: str
    file_path: str
    start_line: int
    end_line: int
    severity: str
    message: str
    cwe: list[str] = Field(default_factory=list)
    impact: str = "UNKNOWN"
    likelihood: str = "UNKNOWN"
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

METADATA_PRIORITY = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2,
    "UNKNOWN": 3,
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
    "LOW": "green",
    "NONE": "cyan",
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
    ".hbs": "html",
    ".vue": "html",
    ".sql": "sql",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
}

AI_SYSTEM_PROMPT = """You are a senior Application Security engineer triaging SAST (Semgrep) findings.
Your job is to classify each finding as VULNERABLE, NEEDS_REVIEW, or FALSE_POSITIVE based strictly on the provided code context.

Decision rules:
1. Do NOT blindly trust the Semgrep rule name or hint — verify the actual data flow and library APIs in the code.
2. NEVER mark a finding as FALSE_POSITIVE just because the code calls an external helper/validator (e.g. `isRedirectAllowed()`, `sanitize()`, `validate()`) whose implementation is NOT visible in the snippet. When safety depends on unseen code, set verdict to "NEEDS_REVIEW" and explain what needs to be verified.
3. Only set verdict to "FALSE_POSITIVE" (with severity "NONE", cwe_id null, fixed_version null) when the visible code clearly proves the input is hardcoded/constant, safely parameterized, or properly auto-escaped by the framework.
4. For severity, keep the exact severity provided by Semgrep when verdict is VULNERABLE or NEEDS_REVIEW, and use "NONE" when verdict is FALSE_POSITIVE.
5. For function_name, return the enclosing function, method, or route handler name, or "<module>" if top-level or template HTML.
6. For explanation, write 2-4 concise sentences explaining the technical root cause and defensive impact.
7. For fixed_version: when verdict is VULNERABLE, you MUST provide a non-null fix — even for config/YAML/JSON/HTML files (e.g., replace hardcoded secrets with an env var reference such as `process.env.SECRET_NAME` or `${SECRET_NAME}`). Return ONLY raw, complete, syntactically valid code/config — NO markdown code fences (```), NO explanatory prose, NO truncation. Set to null if verdict is FALSE_POSITIVE.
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


def run_semgrep(
    target_path: str,
    configs: list[str] | None = None,
    excludes: list[str] | None = None,
) -> dict:
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    work_dir = get_base_dir(target_path)
    scan_target = target.name if target.is_file() else "."
    active_configs = configs or DEFAULT_SEMGREP_CONFIGS

    semgrep_bin = find_semgrep_in_wsl()
    cmd = ["wsl", semgrep_bin, "scan"]
    for cfg in active_configs:
        cmd.extend(["--config", cfg])
    if target.is_dir() and excludes:
        for pattern in excludes:
            cmd.extend(["--exclude", pattern])
    cmd.extend(["--json", scan_target])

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
        metadata = extra.get("metadata", {})
        raw_severity = str(extra.get("severity", "INFO")).upper()
        impact = str(metadata.get("impact", "UNKNOWN")).upper()
        likelihood = str(metadata.get("likelihood", "UNKNOWN")).upper()
        confidence = str(metadata.get("confidence", "UNKNOWN")).upper()

        severity = SEMGREP_SEVERITY_MAP.get(raw_severity, raw_severity)
        if severity == "MEDIUM" and impact == "HIGH" and likelihood in {"HIGH", "MEDIUM"}:
            severity = "HIGH"

        if severity not in allowed:
            continue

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
                impact=impact,
                likelihood=likelihood,
                confidence=confidence,
            )
        )

    findings.sort(
        key=lambda f: (
            SEVERITY_PRIORITY.get(f.severity, 99),
            METADATA_PRIORITY.get(f.impact, 99),
            METADATA_PRIORITY.get(f.confidence, 99),
            f.file_path,
            f.start_line,
        )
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


def extract_code_context(
    base_dir: Path,
    finding: SemgrepFinding,
    context_lines: int = 35,
    header_lines: int = 20,
) -> str:
    full_path = (base_dir / finding.file_path).resolve()
    if not full_path.is_file():
        raise FileNotFoundError(f"Source file not found: {full_path}")

    lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return ""

    start = max(1, finding.start_line - context_lines)
    end = min(len(lines), finding.end_line + context_lines)

    snippet: list[str] = []
    if start > header_lines + 1:
        for line_num in range(1, min(header_lines, len(lines)) + 1):
            snippet.append(f"   {line_num:4d} | {lines[line_num - 1]}")
        snippet.append(f"   ... (lines {header_lines + 1}-{start - 1} omitted) ...")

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

    log_msg("INFO", "Ollama is not running. Starting Ollama server in the background...")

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


def _clean_code_snippet(code: str | None) -> str | None:
    if not code:
        return None
    cleaned = code.strip()
    if not cleaned:
        return None

    fenced = re.search(r"```[a-zA-Z0-9_-]*\n(.*?)```", cleaned, flags=re.DOTALL)
    if fenced:
        return fenced.group(1).strip()

    cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*\n?", "", cleaned)
    cleaned = re.sub(r"\n?```\s*$", "", cleaned)
    return cleaned.strip() or None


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
        options={
            "temperature": 0.0,
            "top_p": 1.0,
            "top_k": 1,
            "seed": 42,
            "num_ctx": 8192,
            "num_predict": 2048,
        },
    )
    report = VulnerabilityReport.model_validate_json(response.message.content)
    if report.verdict == "FALSE_POSITIVE":
        report.severity = "NONE"
        report.cwe_id = None
        report.fixed_version = None
    else:
        report.severity = finding.severity
        report.fixed_version = _clean_code_snippet(report.fixed_version)
    return report


def display_ai_report(
    finding: SemgrepFinding,
    report: VulnerabilityReport,
    index: int,
    total: int,
) -> None:
    severity = report.severity.upper()
    sev_style = SEVERITY_STYLES.get(severity, "white")

    if report.verdict == "FALSE_POSITIVE":
        title = f"[{index}/{total}] FALSE POSITIVE — {finding.file_path}:{finding.start_line}"
        body = (
            f"[bold]Function:[/bold] {escape(report.function_name)}\n"
            f"[bold]AI Verdict:[/bold] [cyan]Safe / False Positive[/cyan]\n\n"
            f"{escape(report.explanation)}"
        )
        console.print(Panel(body, title=escape(title), border_style="cyan"))
        return

    border = "red" if severity in {"CRITICAL", "HIGH"} else "yellow" if severity == "MEDIUM" else "green"

    if report.verdict == "NEEDS_REVIEW":
        title = f"[{index}/{total}] {severity} · NEEDS REVIEW — {finding.file_path}:{finding.start_line}"
        verdict_line = (
            f"[bold]AI Verdict:[/bold] [{sev_style}]Needs Manual Review (unseen helper/context)[/{sev_style}]\n"
        )
    else:
        title = f"[{index}/{total}] {severity} — {finding.file_path}:{finding.start_line}"
        verdict_line = ""

    cwe_text = report.cwe_id or "N/A"
    header = (
        f"[bold]Function:[/bold] {escape(report.function_name)}\n"
        f"{verdict_line}"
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
    else:
        renderables.append(
            "\n[bold]Suggested Fix:[/bold]\n"
            "[dim]No automated patch provided — manual remediation required (see Explanation above).[/dim]"
        )

    console.print(Panel(Group(*renderables), title=escape(title), border_style=border))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="trustmebro",
        description="Static vulnerability scanner powered by Semgrep and a local AI model.",
    )
    parser.add_argument(
        "target",
        help="Path to the file or directory to scan.",
    )
    parser.add_argument(
        "-c",
        "--config",
        action="append",
        dest="configs",
        help=(
            "Semgrep ruleset/config to use. Repeat flag for multiple configs "
            f"(default: {', '.join(DEFAULT_SEMGREP_CONFIGS)})."
        ),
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
        "--include-tests",
        action="store_true",
        help="Include test/spec directories that are excluded by default.",
    )
    parser.add_argument(
        "--include-low",
        action="store_true",
        help="Include LOW severity findings (excluded by default).",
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
    active_configs = args.configs or DEFAULT_SEMGREP_CONFIGS
    config_label = ", ".join(active_configs)
    excludes = None if args.include_tests else DEFAULT_EXCLUDES

    try:
        log_msg("INFO", f"Starting Semgrep scan on: {args.target} (config: {config_label})")
        data = run_semgrep(args.target, configs=active_configs, excludes=excludes)
    except (FileNotFoundError, RuntimeError) as exc:
        log_msg("ERROR", str(exc))
        sys.exit(1)

    raw_count = len(data.get("results", []))
    allowed_severities = (
        DEFAULT_ALLOWED_SEVERITIES | {"LOW"}
        if args.include_low
        else DEFAULT_ALLOWED_SEVERITIES
    )
    filtered = filter_findings(data, allowed_severities=allowed_severities)
    findings = deduplicate_findings(filtered)
    log_msg(
        "INFO",
        f"Semgrep finished: {raw_count} raw vulnerabilities, {len(filtered)} after severity filter, {len(findings)} unique locations in code.",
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
        needs_review = 0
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

                if report.verdict == "VULNERABLE":
                    confirmed += 1
                elif report.verdict == "NEEDS_REVIEW":
                    needs_review += 1
                else:
                    false_positives += 1

                ai_results.append((finding, report))
                display_ai_report(finding, report, idx, total)

            log_msg(
                "INFO",
                f"AI triage finished: {confirmed} vulnerable, {needs_review} needs review, {false_positives} false positive(s).",
            )
        finally:
            if args.pdf:
                _save_pdf_report(
                    target=args.target,
                    config=config_label,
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
            config=config_label,
            model=None,
            raw_count=raw_count,
            filtered_count=len(filtered),
            findings=findings,
            ai_results=[],
        )


if __name__ == "__main__":
    main()
