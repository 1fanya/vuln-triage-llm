"""Report generation for triage results.

Outputs reports in three formats:
    - Terminal: Rich-formatted, color-coded display
    - JSON: Full structured data for programmatic use
    - Markdown: Clean report for sharing or pasting into tickets
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .config import Config

console = Console()

# Priority color mapping
PRIORITY_COLORS = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
    "INFORMATIONAL": "bold blue",
}

PRIORITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "INFORMATIONAL": "🔵",
}


class ReportGenerator:
    """Generates triage reports in multiple formats.

    Supports terminal (rich), JSON, and Markdown output.
    """

    def __init__(self, config: Config) -> None:
        """Initialize with configuration.

        Args:
            config: Application configuration with reports_dir.
        """
        self.reports_dir = config.reports_dir

    # ------------------------------------------------------------------ #
    #  Terminal Output                                                     #
    # ------------------------------------------------------------------ #

    def print_terminal(self, report: dict[str, Any]) -> None:
        """Print a color-coded triage report to the terminal.

        Args:
            report: Unified triage report dict.
        """
        cve_id = report.get("cve_id", "Unknown")
        nvd = report.get("nvd_data", {})
        triage = report.get("triage_analysis", {})
        exploit = report.get("exploit_assessment", {})
        remediation = report.get("remediation_plan", {})
        executive = report.get("executive_summary", "")

        priority = triage.get("triage_priority", "UNKNOWN")
        priority_color = PRIORITY_COLORS.get(priority, "white")
        priority_emoji = PRIORITY_EMOJI.get(priority, "⚪")

        # Description (first 100 chars)
        desc = nvd.get("description", "No description")
        short_desc = desc[:120] + "..." if len(desc) > 120 else desc

        # Header
        console.print()
        header_text = f"  {cve_id} — {short_desc}"
        console.print(Panel(
            header_text,
            title="[bold]CVE TRIAGE REPORT[/bold]",
            border_style="bright_cyan",
            expand=True,
        ))

        # Key metrics table
        metrics_table = Table(show_header=False, expand=True, box=None, padding=(0, 2))
        metrics_table.add_column("Label", style="bold", width=24)
        metrics_table.add_column("Value")

        metrics_table.add_row(
            "Priority:",
            Text(f"{priority_emoji} {priority}", style=priority_color),
        )
        metrics_table.add_row(
            "CVSS Score:",
            self._format_cvss(nvd.get("cvss_score"), nvd.get("cvss_severity", "")),
        )
        metrics_table.add_row(
            "Exploitation:",
            Text(
                triage.get("exploitation_likelihood", "Unknown"),
                style="bold red" if triage.get("exploitation_likelihood") == "ACTIVELY_EXPLOITED" else "white",
            ),
        )
        metrics_table.add_row(
            "Exploit Maturity:",
            Text(exploit.get("exploit_maturity", "Unknown")),
        )
        metrics_table.add_row(
            "Time to Remediate:",
            Text(
                triage.get("time_to_remediate", "Unknown"),
                style="bold" if triage.get("time_to_remediate") == "IMMEDIATE" else "",
            ),
        )
        metrics_table.add_row(
            "Attack Complexity:",
            Text(triage.get("attack_complexity", "Unknown")),
        )
        metrics_table.add_row(
            "Confidence:",
            Text(triage.get("confidence", "Unknown")),
        )
        metrics_table.add_row(
            "Known Exploited (KEV):",
            Text(
                "YES" if nvd.get("known_exploited") else "No",
                style="bold red" if nvd.get("known_exploited") else "dim",
            ),
        )

        console.print(Panel(metrics_table, title="[bold]Key Metrics[/bold]", border_style="cyan"))

        # Impact Summary
        if triage.get("impact_summary"):
            console.print(Panel(
                triage["impact_summary"],
                title="[bold]Impact Summary[/bold]",
                border_style="yellow",
            ))

        # Recommended Actions
        actions = triage.get("recommended_actions", [])
        if actions:
            actions_text = "\n".join(f"  {i}. {a}" for i, a in enumerate(actions, 1))
            console.print(Panel(
                actions_text,
                title="[bold]Recommended Actions[/bold]",
                border_style="green",
            ))

        # Compensating Controls
        controls = triage.get("compensating_controls", [])
        if controls:
            controls_text = "\n".join(f"  • {c}" for c in controls)
            console.print(Panel(
                controls_text,
                title="[bold]Compensating Controls[/bold]",
                border_style="blue",
            ))

        # Remediation Timeline
        if remediation:
            timeline_table = Table(title="Remediation Timeline", expand=True, border_style="cyan")
            timeline_table.add_column("Phase", style="bold", width=16)
            timeline_table.add_column("Actions")

            for label, key in [
                ("Immediate (24h)", "immediate_actions"),
                ("Short-term (7d)", "short_term_mitigations"),
                ("Long-term (30d)", "long_term_fixes"),
            ]:
                items = remediation.get(key, [])
                if items:
                    timeline_table.add_row(label, "\n".join(f"• {item}" for item in items))

            console.print(timeline_table)

        # Executive Summary
        if executive:
            console.print(Panel(
                executive,
                title="[bold]Executive Summary[/bold]",
                border_style="magenta",
            ))

        # Reasoning
        if triage.get("reasoning"):
            console.print(Panel(
                triage["reasoning"],
                title="[bold]Triage Reasoning[/bold]",
                border_style="dim",
            ))

        # Token usage
        tokens = report.get("token_usage", {})
        if tokens:
            console.print(
                f"\n  [dim]Token usage: {tokens.get('input', 0)} input / "
                f"{tokens.get('output', 0)} output / {tokens.get('total', 0)} total[/dim]"
            )

    @staticmethod
    def _format_cvss(score: float | None, severity: str) -> Text:
        """Format CVSS score with color coding.

        Args:
            score: CVSS base score.
            severity: CVSS severity string.

        Returns:
            Rich Text with appropriate styling.
        """
        if score is None:
            return Text("N/A", style="dim")

        if score >= 9.0:
            style = "bold white on red"
        elif score >= 7.0:
            style = "bold red"
        elif score >= 4.0:
            style = "bold yellow"
        else:
            style = "bold green"

        return Text(f"{score} ({severity})", style=style)

    # ------------------------------------------------------------------ #
    #  JSON Output                                                        #
    # ------------------------------------------------------------------ #

    def save_json(self, report: dict[str, Any], path: Path | None = None) -> Path:
        """Save full triage report as JSON.

        Args:
            report: Unified triage report dict.
            path: Optional explicit output path.

        Returns:
            Path to the saved file.
        """
        if path is None:
            cve_id = report.get("cve_id", "unknown")
            date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            path = self.reports_dir / f"{cve_id}_{date_str}.json"

        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)

        console.print(f"[dim]Report saved to {path}[/dim]")
        return path

    # ------------------------------------------------------------------ #
    #  Markdown Output                                                    #
    # ------------------------------------------------------------------ #

    def save_markdown(self, report: dict[str, Any], path: Path | None = None) -> Path:
        """Save triage report as Markdown.

        Args:
            report: Unified triage report dict.
            path: Optional explicit output path.

        Returns:
            Path to the saved file.
        """
        if path is None:
            cve_id = report.get("cve_id", "unknown")
            date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            path = self.reports_dir / f"{cve_id}_{date_str}.md"

        md = self._build_markdown(report)

        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(md)

        console.print(f"[dim]Report saved to {path}[/dim]")
        return path

    def _build_markdown(self, report: dict[str, Any]) -> str:
        """Build markdown content from a triage report.

        Args:
            report: Unified triage report dict.

        Returns:
            Formatted markdown string.
        """
        cve_id = report.get("cve_id", "Unknown")
        nvd = report.get("nvd_data", {})
        triage = report.get("triage_analysis", {})
        exploit = report.get("exploit_assessment", {})
        remediation = report.get("remediation_plan", {})
        executive = report.get("executive_summary", "")

        priority = triage.get("triage_priority", "UNKNOWN")
        emoji = PRIORITY_EMOJI.get(priority, "⚪")

        lines = [
            f"# {emoji} {cve_id} — Triage Report",
            "",
            f"**Generated:** {report.get('generated_at', 'N/A')}",
            "",
            "## Key Metrics",
            "",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| **Priority** | {priority} |",
            f"| **CVSS Score** | {nvd.get('cvss_score', 'N/A')} ({nvd.get('cvss_severity', 'N/A')}) |",
            f"| **Exploitation Likelihood** | {triage.get('exploitation_likelihood', 'N/A')} |",
            f"| **Exploit Maturity** | {exploit.get('exploit_maturity', 'N/A')} |",
            f"| **Time to Remediate** | {triage.get('time_to_remediate', 'N/A')} |",
            f"| **Attack Complexity** | {triage.get('attack_complexity', 'N/A')} |",
            f"| **Confidence** | {triage.get('confidence', 'N/A')} |",
            f"| **Known Exploited (KEV)** | {'Yes' if nvd.get('known_exploited') else 'No'} |",
            "",
            "## Description",
            "",
            nvd.get("description", "No description available."),
            "",
        ]

        # Impact
        if triage.get("impact_summary"):
            lines += ["## Impact Summary", "", triage["impact_summary"], ""]

        # Executive Summary
        if executive:
            lines += ["## Executive Summary", "", executive, ""]

        # Recommended Actions
        actions = triage.get("recommended_actions", [])
        if actions:
            lines += ["## Recommended Actions", ""]
            for i, action in enumerate(actions, 1):
                lines.append(f"{i}. {action}")
            lines.append("")

        # Compensating Controls
        controls = triage.get("compensating_controls", [])
        if controls:
            lines += ["## Compensating Controls", ""]
            for ctrl in controls:
                lines.append(f"- {ctrl}")
            lines.append("")

        # Exploitation Assessment
        lines += [
            "## Exploitation Assessment",
            "",
            f"| Factor | Assessment |",
            f"|--------|-----------|",
            f"| Public Exploit Available | {'Yes' if exploit.get('public_exploit_available') else 'No'} |",
            f"| Actively Exploited | {'Yes' if exploit.get('actively_exploited') else 'No'} |",
            f"| Skill Level Required | {exploit.get('skill_level_required', 'N/A')} |",
            f"| Exploit Maturity | {exploit.get('exploit_maturity', 'N/A')} |",
            f"| Blast Radius | {exploit.get('blast_radius', 'N/A')} |",
            "",
        ]

        preconditions = exploit.get("preconditions", [])
        if preconditions:
            lines += ["### Preconditions", ""]
            for p in preconditions:
                lines.append(f"- {p}")
            lines.append("")

        # Remediation Plan
        if remediation:
            lines += ["## Remediation Plan", ""]
            for label, key in [
                ("### Immediate Actions (24 hours)", "immediate_actions"),
                ("### Short-Term Mitigations (7 days)", "short_term_mitigations"),
                ("### Long-Term Fixes (30 days)", "long_term_fixes"),
                ("### Verification Steps", "verification_steps"),
                ("### Rollback Plan", "rollback_plan"),
            ]:
                items = remediation.get(key, [])
                if items:
                    lines += [label, ""]
                    for item in items:
                        lines.append(f"- {item}")
                    lines.append("")

        # Triage Reasoning
        if triage.get("reasoning"):
            lines += ["## Triage Reasoning", "", triage["reasoning"], ""]

        # Affected Products
        products = nvd.get("affected_products", [])
        if products:
            lines += ["## Affected Products", ""]
            for p in products:
                lines.append(f"- `{p}`")
            lines.append("")

        # References
        refs = nvd.get("references", [])
        if refs:
            lines += ["## References", ""]
            for r in refs:
                tags = f" ({', '.join(r.get('tags', []))})" if r.get("tags") else ""
                lines.append(f"- {r.get('url', '')}{tags}")
            lines.append("")

        lines.append("---")
        lines.append(f"*Report generated by LLM Vulnerability Triage Tool*")

        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    #  Batch Summary                                                      #
    # ------------------------------------------------------------------ #

    def print_batch_summary(self, reports: list[dict[str, Any]]) -> None:
        """Print a summary table for batch triage results.

        Args:
            reports: List of triage report dicts.
        """
        table = Table(
            title="Batch Triage Summary",
            expand=True,
            border_style="bright_cyan",
        )
        table.add_column("CVE ID", style="bold", width=18)
        table.add_column("Priority", width=14)
        table.add_column("CVSS", width=8, justify="center")
        table.add_column("Exploitation", width=20)
        table.add_column("Remediate By", width=14)
        table.add_column("KEV", width=5, justify="center")

        for report in reports:
            triage = report.get("triage_analysis", {})
            nvd = report.get("nvd_data", {})
            priority = triage.get("triage_priority", "UNKNOWN")
            priority_style = PRIORITY_COLORS.get(priority, "white")
            emoji = PRIORITY_EMOJI.get(priority, "⚪")

            cvss_score = nvd.get("cvss_score")
            cvss_str = str(cvss_score) if cvss_score is not None else "N/A"

            table.add_row(
                report.get("cve_id", "Unknown"),
                Text(f"{emoji} {priority}", style=priority_style),
                cvss_str,
                triage.get("exploitation_likelihood", "Unknown"),
                triage.get("time_to_remediate", "Unknown"),
                "🔴" if nvd.get("known_exploited") else "—",
            )

        console.print()
        console.print(table)

    def save_batch_report(
        self, reports: list[dict[str, Any]], path: Path | None = None
    ) -> Path:
        """Save a combined batch report in Markdown.

        Args:
            reports: List of triage report dicts.
            path: Optional explicit output path.

        Returns:
            Path to the saved file.
        """
        if path is None:
            date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            path = self.reports_dir / f"batch_report_{date_str}.md"

        lines = [
            "# Batch Vulnerability Triage Report",
            "",
            f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
            f"**Total CVEs:** {len(reports)}",
            "",
            "## Summary",
            "",
            "| CVE ID | Priority | CVSS | Exploitation | Remediate By | KEV |",
            "|--------|----------|------|-------------|--------------|-----|",
        ]

        for report in reports:
            triage = report.get("triage_analysis", {})
            nvd = report.get("nvd_data", {})
            priority = triage.get("triage_priority", "UNKNOWN")
            emoji = PRIORITY_EMOJI.get(priority, "⚪")
            cvss = nvd.get("cvss_score", "N/A")
            kev = "Yes" if nvd.get("known_exploited") else "No"

            lines.append(
                f"| {report.get('cve_id', 'N/A')} | {emoji} {priority} | {cvss} | "
                f"{triage.get('exploitation_likelihood', 'N/A')} | "
                f"{triage.get('time_to_remediate', 'N/A')} | {kev} |"
            )

        lines.append("")
        lines.append("---")
        lines.append("")

        # Individual reports
        for report in reports:
            lines.append(self._build_markdown(report))
            lines.append("")
            lines.append("---")
            lines.append("")

        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        console.print(f"\n[dim]Batch report saved to {path}[/dim]")
        return path
