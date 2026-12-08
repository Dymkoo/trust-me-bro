from datetime import datetime
import logging
from pathlib import Path
from typing import Any


SEVERITY_RGB: dict[str, tuple[int, int, int]] = {
    "CRITICAL": (185, 28, 28),
    "HIGH": (220, 38, 38),
    "MEDIUM": (217, 119, 6),
    "LOW": (22, 163, 74),
    "NONE": (8, 145, 178),
}

BANNER_COLORS: dict[str, tuple[tuple[int, int, int], tuple[int, int, int]]] = {
    "CRITICAL": ((254, 226, 226), (153, 27, 27)),
    "HIGH": ((254, 226, 226), (153, 27, 27)),
    "MEDIUM": ((254, 243, 199), (146, 64, 14)),
    "LOW": ((220, 252, 231), (22, 101, 52)),
    "SAFE": ((207, 250, 254), (14, 116, 144)),
    "ERROR": ((254, 226, 226), (153, 27, 27)),
}


def _find_font(candidates: list[str]) -> str | None:
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    return None


def export_pdf_report(
    *,
    target: str,
    config: str,
    model: str | None,
    raw_count: int,
    filtered_count: int,
    findings: list[Any],
    ai_results: list[tuple[Any, Any]],
    ai_errors: list[tuple[Any, str]] | None = None,
    output_dir: Path | None = None,
) -> Path:
    try:
        from fpdf import FPDF
        from fpdf.enums import TableBordersLayout, TableCellFillMode
        from fpdf.fonts import FontFace
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires 'fpdf2'. Install dependencies with: pip install -e ."
        ) from exc

    logging.getLogger("fontTools").setLevel(logging.ERROR)

    now = datetime.now()
    report_stem = f"trustmebro_report_{now.strftime('%Y-%m-%d_%H-%M-%S')}"
    output_path = (output_dir or Path.cwd()) / f"{report_stem}.pdf"

    sans_regular = _find_font(
        [
            r"C:\Windows\Fonts\arial.ttf",
            r"C:\Windows\Fonts\segoeui.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    )
    sans_bold = _find_font(
        [
            r"C:\Windows\Fonts\arialbd.ttf",
            r"C:\Windows\Fonts\segoeuib.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
    )
    mono_regular = _find_font(
        [
            r"C:\Windows\Fonts\consola.ttf",
            r"C:\Windows\Fonts\cour.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
    )

    class TrustMeBroPDF(FPDF):
        def __init__(self) -> None:
            super().__init__(orientation="P", unit="mm", format="A4")
            self.set_margins(12, 14, 12)
            self.set_auto_page_break(auto=True, margin=16)
            self.alias_nb_pages()

            if sans_regular and sans_bold:
                self.add_font("AppSans", "", sans_regular)
                self.add_font("AppSans", "B", sans_bold)
                self.sans_family = "AppSans"
                self.unicode_ready = True
            else:
                self.sans_family = "Helvetica"
                self.unicode_ready = False

            if mono_regular:
                self.add_font("AppMono", "", mono_regular)
                self.mono_family = "AppMono"
                self.mono_unicode = True
            else:
                self.mono_family = "Courier"
                self.mono_unicode = False

        def clean(self, text: str, *, mono: bool = False) -> str:
            text = str(text).replace("\t", "    ").replace("\r\n", "\n").replace("\r", "\n")
            if self.mono_unicode if mono else self.unicode_ready:
                return text
            return text.encode("latin-1", "replace").decode("latin-1")

        def footer(self) -> None:
            self.set_y(-12)
            self.set_draw_color(203, 213, 225)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.set_y(-10.5)
            self.set_font(self.sans_family, "", 8)
            self.set_text_color(100, 116, 139)
            self.cell(0, 6, self.clean(f"TrustMeBro SAST + AI Scanner  |  {report_stem}"), align="L")
            self.set_x(self.l_margin)
            self.cell(0, 6, f"Page {self.page_no()} / {{nb}}", align="R")

        def section_heading(self, title: str) -> None:
            self.ln(3)
            self.set_font(self.sans_family, "B", 13)
            self.set_text_color(15, 23, 42)
            self.cell(0, 8, self.clean(title), new_x="LMARGIN", new_y="NEXT")
            self.set_draw_color(51, 65, 85)
            self.set_line_width(0.4)
            self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
            self.set_line_width(0.2)
            self.ln(3)

    pdf = TrustMeBroPDF()
    pdf.set_title(report_stem)
    pdf.set_author("TrustMeBro Scanner")
    pdf.add_page()

    # Header banner
    banner_x = pdf.l_margin
    banner_y = pdf.get_y()
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(banner_x, banner_y, pdf.epw, 21, style="F")
    pdf.set_xy(banner_x + 4, banner_y + 2.5)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(pdf.sans_family, "B", 16)
    pdf.cell(0, 9, pdf.clean("TrustMeBro Security Report"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(banner_x + 4)
    pdf.set_font(pdf.sans_family, "", 9)
    pdf.set_text_color(203, 213, 225)
    pdf.cell(
        0,
        6,
        pdf.clean(f"{report_stem}   |   Generated: {now.strftime('%Y-%m-%d %H:%M:%S')}"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_y(banner_y + 24)
    pdf.set_fill_color(255, 255, 255)

    # Scan metadata & summary box
    confirmed = sum(1 for _, rep in ai_results if getattr(rep, "verdict", "VULNERABLE" if rep.is_vulnerable else "FALSE_POSITIVE") == "VULNERABLE")
    needs_review = sum(1 for _, rep in ai_results if getattr(rep, "verdict", None) == "NEEDS_REVIEW")
    false_positives = sum(1 for _, rep in ai_results if getattr(rep, "verdict", "VULNERABLE" if rep.is_vulnerable else "FALSE_POSITIVE") == "FALSE_POSITIVE")
    errors_count = len(ai_errors or [])

    meta_lines = [
        ("Target:", target),
        ("Semgrep Config:", config),
        ("AI Model:", model if model else "Skipped (--no-ai)"),
        (
            "Semgrep Summary:",
            f"{raw_count} raw vulnerabilities, {filtered_count} after severity filter, {len(findings)} unique locations in code",
        ),
    ]
    if model:
        ai_summary = (
            f"{len(ai_results)} analyzed — {confirmed} vulnerable, "
            f"{needs_review} needs review, {false_positives} false positive(s)"
        )
        if errors_count:
            ai_summary += f", {errors_count} failed"
        meta_lines.append(("AI Triage Summary:", ai_summary))

    pdf.set_font(pdf.sans_family, "", 9)
    pdf.set_text_color(15, 23, 42)
    pdf.set_draw_color(226, 232, 240)
    label_style = FontFace(emphasis="BOLD", color=(51, 65, 85), fill_color=(248, 250, 252))
    value_style = FontFace(color=(15, 23, 42), fill_color=(248, 250, 252))
    with pdf.table(
        col_widths=(36, 150),
        first_row_as_headings=False,
        borders_layout=TableBordersLayout.NONE,
        cell_fill_mode=TableCellFillMode.NONE,
        line_height=4.8,
        padding=1.2,
    ) as meta_table:
        for label, value in meta_lines:
            row = meta_table.row()
            row.cell(pdf.clean(label), style=label_style)
            row.cell(pdf.clean(value), style=value_style)
    pdf.ln(3)

    # Section 1: Semgrep Findings Table
    pdf.section_heading(f"1. Semgrep Findings ({len(findings)})")

    if not findings:
        pdf.set_font(pdf.sans_family, "", 10)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(0, 7, "No findings matched the severity filter.", new_x="LMARGIN", new_y="NEXT")
    else:
        header_style = FontFace(
            emphasis="BOLD",
            color=(255, 255, 255),
            fill_color=(30, 41, 59),
            size_pt=9,
        )
        pdf.set_font(pdf.sans_family, "", 8.5)
        pdf.set_draw_color(203, 213, 225)
        pdf.set_text_color(15, 23, 42)
        pdf.set_fill_color(255, 255, 255)

        with pdf.table(
            col_widths=(10, 22, 58, 16, 60, 20),
            headings_style=header_style,
            cell_fill_mode=TableCellFillMode.NONE,
            line_height=5.5,
            padding=1.8,
            text_align=("RIGHT", "CENTER", "LEFT", "RIGHT", "LEFT", "LEFT"),
        ) as table:
            head = table.row()
            for col_name in ("#", "Severity", "File", "Line", "Rule", "CWE"):
                head.cell(col_name)

            for idx, finding in enumerate(findings, start=1):
                short_rule = finding.rule_id.split(".")[-1]
                if finding.extra_rules:
                    short_rule = f"{short_rule} (+{len(finding.extra_rules)})"
                cwe_short = finding.cwe[0].split(":")[0] if finding.cwe else "-"
                line_range = (
                    f"{finding.start_line}"
                    if finding.start_line == finding.end_line
                    else f"{finding.start_line}-{finding.end_line}"
                )
                row_bg = (255, 255, 255) if idx % 2 == 1 else (248, 250, 252)
                row_style = FontFace(color=(15, 23, 42), fill_color=row_bg)
                sev_color = SEVERITY_RGB.get(finding.severity, (15, 23, 42))
                sev_style = FontFace(emphasis="BOLD", color=sev_color, fill_color=row_bg)

                row = table.row(style=row_style)
                row.cell(str(idx))
                row.cell(pdf.clean(finding.severity), style=sev_style)
                row.cell(pdf.clean(finding.file_path))
                row.cell(line_range)
                row.cell(pdf.clean(short_rule))
                row.cell(pdf.clean(cwe_short))

    # Section 2: AI Triage Results
    if ai_results or ai_errors:
        total_ai = len(ai_results) + errors_count
        pdf.section_heading(f"2. AI Triage Results ({len(ai_results)}/{total_ai})")

        for idx, (finding, report) in enumerate(ai_results, start=1):
            severity = report.severity.upper()
            verdict = getattr(
                report,
                "verdict",
                "VULNERABLE" if report.is_vulnerable else "FALSE_POSITIVE",
            )
            if pdf.get_y() > pdf.h - 55:
                pdf.add_page()

            if verdict == "FALSE_POSITIVE":
                bg_rgb, fg_rgb = BANNER_COLORS["SAFE"]
                card_title = f"[{idx}/{total_ai}] FALSE POSITIVE — {finding.file_path}:{finding.start_line}"
            elif verdict == "NEEDS_REVIEW":
                bg_rgb, fg_rgb = BANNER_COLORS.get(severity, BANNER_COLORS["LOW"])
                card_title = f"[{idx}/{total_ai}] {severity} · NEEDS REVIEW — {finding.file_path}:{finding.start_line}"
            else:
                bg_rgb, fg_rgb = BANNER_COLORS.get(severity, BANNER_COLORS["LOW"])
                card_title = f"[{idx}/{total_ai}] {severity} — {finding.file_path}:{finding.start_line}"

            # Colored verdict header bar with left accent stripe
            bar_y = pdf.get_y()
            pdf.set_fill_color(*bg_rgb)
            pdf.set_text_color(*fg_rgb)
            pdf.set_font(pdf.sans_family, "B", 10)
            pdf.multi_cell(0, 7.5, pdf.clean(f"   {card_title}"), fill=True, new_x="LMARGIN", new_y="NEXT")
            bar_h = pdf.get_y() - bar_y
            pdf.set_fill_color(*fg_rgb)
            pdf.rect(pdf.l_margin, bar_y, 1.4, bar_h, style="F")
            pdf.set_fill_color(255, 255, 255)
            pdf.ln(1.5)

            # Metadata row
            pdf.set_text_color(51, 65, 85)
            pdf.set_font(pdf.sans_family, "B", 9)
            pdf.write(5.5, "Function: ")
            pdf.set_font(pdf.sans_family, "", 9)
            pdf.write(5.5, pdf.clean(f"{report.function_name}    "))

            if verdict == "FALSE_POSITIVE":
                pdf.set_font(pdf.sans_family, "B", 9)
                pdf.write(5.5, "AI Verdict: ")
                pdf.set_text_color(8, 145, 178)
                pdf.write(5.5, "Safe / False Positive")
            else:
                if verdict == "NEEDS_REVIEW":
                    pdf.set_font(pdf.sans_family, "B", 9)
                    pdf.write(5.5, "AI Verdict: ")
                    pdf.set_text_color(*SEVERITY_RGB.get(severity, (15, 23, 42)))
                    pdf.write(5.5, "Needs Review    ")
                    pdf.set_text_color(51, 65, 85)

                pdf.set_font(pdf.sans_family, "B", 9)
                pdf.write(5.5, "Severity: ")
                pdf.set_text_color(*SEVERITY_RGB.get(severity, (15, 23, 42)))
                pdf.write(5.5, pdf.clean(f"{severity}    "))

                pdf.set_text_color(51, 65, 85)
                pdf.write(5.5, "CWE: ")
                pdf.set_font(pdf.sans_family, "", 9)
                pdf.write(5.5, pdf.clean(report.cwe_id or "N/A"))

            pdf.ln(7)

            # Explanation
            pdf.set_text_color(15, 23, 42)
            pdf.set_font(pdf.sans_family, "B", 9)
            pdf.cell(0, 5.5, "Explanation:", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font(pdf.sans_family, "", 9)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(0, 5, pdf.clean(report.explanation), new_x="LMARGIN", new_y="NEXT")

            # Suggested Fix code block
            if verdict != "FALSE_POSITIVE":
                pdf.ln(2)
                pdf.set_font(pdf.sans_family, "B", 9)
                pdf.set_text_color(15, 23, 42)
                pdf.cell(0, 5.5, "Suggested Fix:", new_x="LMARGIN", new_y="NEXT")

                if report.fixed_version:
                    code_lines = report.fixed_version.splitlines()
                    numbered_code = "\n".join(
                        f" {line_no:3d} | {line}" for line_no, line in enumerate(code_lines, start=1)
                    )
                    pdf.set_fill_color(241, 245, 249)
                    pdf.set_draw_color(203, 213, 225)
                    pdf.set_text_color(15, 23, 42)
                    pdf.set_font(pdf.mono_family, "", 8)
                    pdf.multi_cell(
                        0,
                        4.8,
                        pdf.clean(numbered_code, mono=True),
                        border=1,
                        fill=True,
                        padding=2,
                        new_x="LMARGIN",
                        new_y="NEXT",
                    )
                    pdf.set_fill_color(255, 255, 255)
                else:
                    pdf.set_font(pdf.sans_family, "", 8.5)
                    pdf.set_text_color(100, 116, 139)
                    pdf.multi_cell(
                        0,
                        5,
                        "No automated patch provided — manual remediation required (see Explanation above).",
                        new_x="LMARGIN",
                        new_y="NEXT",
                    )

            pdf.ln(5)

        if ai_errors:
            for finding, err_msg in ai_errors:
                bg_rgb, fg_rgb = BANNER_COLORS["ERROR"]
                pdf.set_fill_color(*bg_rgb)
                pdf.set_text_color(*fg_rgb)
                pdf.set_font(pdf.sans_family, "B", 9.5)
                pdf.multi_cell(
                    0,
                    6.5,
                    pdf.clean(f"  AI ANALYSIS ERROR — {finding.file_path}:{finding.start_line}"),
                    fill=True,
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
                pdf.set_font(pdf.sans_family, "", 8.5)
                pdf.set_text_color(30, 41, 59)
                pdf.multi_cell(0, 5, pdf.clean(err_msg), new_x="LMARGIN", new_y="NEXT")
                pdf.ln(3)

    pdf.output(str(output_path))
    return output_path
