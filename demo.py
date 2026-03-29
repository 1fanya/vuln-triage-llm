#!/usr/bin/env python3
"""Interactive CLI demo for the LLM Vulnerability Triage Tool.

Usage:
    python demo.py [--provider anthropic|openai|ollama]
"""

import argparse
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.config import load_config
from src.triage import VulnTriager
from src.report import ReportGenerator

console = Console()

BANNER = """
╔════════════════════════════════════════════════════════╗
║        LLM Vulnerability Triage Tool                  ║
║        Automated CVE Analysis & Triage                ║
╚════════════════════════════════════════════════════════╝
"""

HELP_TEXT = """
[bold cyan]Commands:[/bold cyan]
  [bold]CVE-YYYY-NNNNN[/bold]      Triage a specific CVE (e.g., CVE-2024-3094)
  [bold]recent[/bold]             Show & triage recent critical CVEs (last 7 days)
  [bold]recent N[/bold]           Show & triage recent critical CVEs (last N days)
  [bold]batch FILE[/bold]         Process CVEs from a file (one per line)
  [bold]search KEYWORD[/bold]     Search NVD and triage results by keyword
  [bold]help[/bold]               Show this help message
  [bold]quit[/bold]               Exit
"""

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def main() -> None:
    """Run the interactive triage CLI."""
    parser = argparse.ArgumentParser(
        description="LLM Vulnerability Triage Tool — Interactive Demo"
    )
    parser.add_argument(
        "--provider",
        choices=["anthropic", "openai", "ollama"],
        default=None,
        help="LLM provider to use (overrides .env)",
    )
    args = parser.parse_args()

    # Load configuration
    config = load_config()
    if args.provider:
        config.llm_provider = args.provider

    console.print(BANNER, style="bold cyan")
    console.print(f"  Provider: [bold]{config.llm_provider}[/bold]", highlight=False)
    console.print()

    # Initialize components
    try:
        triager = VulnTriager(config)
        reporter = ReportGenerator(config)
    except Exception as e:
        console.print(f"[red]Failed to initialize: {e}[/red]")
        console.print("[dim]Check your .env file and API keys.[/dim]")
        sys.exit(1)

    console.print(HELP_TEXT)

    # REPL loop
    while True:
        try:
            user_input = console.input("[bold green]> [/bold green]").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Goodbye![/dim]")
            break

        if not user_input:
            continue

        cmd = user_input.lower()

        # ---- Quit ----
        if cmd in ("quit", "exit", "q"):
            console.print("[dim]Goodbye![/dim]")
            break

        # ---- Help ----
        elif cmd == "help":
            console.print(HELP_TEXT)

        # ---- Recent Critical CVEs ----
        elif cmd.startswith("recent"):
            parts = cmd.split()
            days = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 7
            try:
                reports = triager.triage_recent_critical(days=days)
                if reports:
                    reporter.print_batch_summary(reports)
                    for r in reports:
                        reporter.print_terminal(r)
                        reporter.save_json(r)
                        reporter.save_markdown(r)
            except Exception as e:
                console.print(f"[red]Error: {e}[/red]")

        # ---- Batch Processing ----
        elif cmd.startswith("batch"):
            parts = user_input.split(maxsplit=1)
            if len(parts) < 2:
                console.print("[red]Usage: batch <filename>[/red]")
                continue
            filepath = Path(parts[1])
            if not filepath.exists():
                console.print(f"[red]File not found: {filepath}[/red]")
                continue
            try:
                cve_ids = [
                    line.strip()
                    for line in filepath.read_text().splitlines()
                    if line.strip() and not line.strip().startswith("#")
                ]
                if not cve_ids:
                    console.print("[yellow]No CVE IDs found in file.[/yellow]")
                    continue
                reports = triager.triage_batch(cve_ids)
                if reports:
                    reporter.print_batch_summary(reports)
                    batch_path = reporter.save_batch_report(reports)
                    for r in reports:
                        reporter.save_json(r)
            except Exception as e:
                console.print(f"[red]Error: {e}[/red]")

        # ---- Search ----
        elif cmd.startswith("search"):
            parts = user_input.split(maxsplit=1)
            if len(parts) < 2:
                console.print("[red]Usage: search <keyword>[/red]")
                continue
            keyword = parts[1]
            console.print(f"[cyan]Searching NVD for '{keyword}'...[/cyan]")
            try:
                results = triager.nvd.search_cves(keyword, limit=5)
                if not results:
                    console.print("[yellow]No results found.[/yellow]")
                    continue
                console.print(f"[green]Found {len(results)} CVEs. Triaging...[/green]")
                cve_ids = [r["cve_id"] for r in results]
                reports = triager.triage_batch(cve_ids)
                if reports:
                    reporter.print_batch_summary(reports)
                    for r in reports:
                        reporter.print_terminal(r)
                        reporter.save_json(r)
                        reporter.save_markdown(r)
            except Exception as e:
                console.print(f"[red]Error: {e}[/red]")

        # ---- Single CVE ----
        elif CVE_PATTERN.match(user_input):
            try:
                report = triager.triage_cve(user_input)
                reporter.print_terminal(report)
                reporter.save_json(report)
                reporter.save_markdown(report)
            except Exception as e:
                console.print(f"[red]Error triaging {user_input}: {e}[/red]")

        else:
            console.print(
                f"[yellow]Unknown command: '{user_input}'. "
                f"Type 'help' for available commands.[/yellow]"
            )


if __name__ == "__main__":
    main()
