#!/usr/bin/env python3
"""Batch CVE triage processor.

Reads CVE IDs from a text file (one per line), triages each one,
and generates a combined report sorted by priority.

Usage:
    python batch.py cves.txt
    python batch.py cves.txt --output reports/batch_report.md
    python batch.py cves.txt --provider openai
"""

import argparse
import sys
from pathlib import Path

from rich.console import Console

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.config import load_config
from src.triage import VulnTriager
from src.report import ReportGenerator

console = Console()


def main() -> None:
    """Run batch CVE triage processing."""
    parser = argparse.ArgumentParser(
        description="Batch CVE Triage — Process multiple CVEs from a file"
    )
    parser.add_argument(
        "input_file",
        type=Path,
        help="Text file with CVE IDs (one per line, # comments allowed)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output path for the combined Markdown report",
    )
    parser.add_argument(
        "--provider",
        choices=["anthropic", "openai", "ollama"],
        default=None,
        help="LLM provider to use (overrides .env)",
    )
    parser.add_argument(
        "--json-dir",
        type=Path,
        default=None,
        help="Directory to save individual JSON reports",
    )
    args = parser.parse_args()

    # Validate input file
    if not args.input_file.exists():
        console.print(f"[red]Error: File not found: {args.input_file}[/red]")
        sys.exit(1)

    # Read CVE IDs
    cve_ids = []
    for line in args.input_file.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            cve_ids.append(line.upper())

    if not cve_ids:
        console.print("[red]Error: No CVE IDs found in file.[/red]")
        sys.exit(1)

    console.print(f"[bold]Found {len(cve_ids)} CVE(s) to process[/bold]")

    # Load configuration
    config = load_config()
    if args.provider:
        config.llm_provider = args.provider

    # Initialize
    try:
        triager = VulnTriager(config)
        reporter = ReportGenerator(config)
    except Exception as e:
        console.print(f"[red]Failed to initialize: {e}[/red]")
        sys.exit(1)

    # Triage all CVEs
    reports = triager.triage_batch(cve_ids)

    if not reports:
        console.print("[yellow]No CVEs were successfully triaged.[/yellow]")
        sys.exit(1)

    # Print summary table
    reporter.print_batch_summary(reports)

    # Save combined batch report
    batch_path = reporter.save_batch_report(reports, path=args.output)

    # Save individual JSON reports
    for report in reports:
        json_dir = args.json_dir or config.reports_dir
        reporter.save_json(report, path=json_dir / f"{report['cve_id']}.json")

    # Print token usage summary
    tokens = triager.llm.total_tokens
    console.print(
        f"\n[bold]Total token usage:[/bold] "
        f"{tokens['input']} input / {tokens['output']} output / {tokens['total']} total"
    )
    console.print(f"\n[bold green]Done! Batch report: {batch_path}[/bold green]")


if __name__ == "__main__":
    main()
