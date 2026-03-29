"""Main triage logic — combines NVD data with LLM analysis.

Orchestrates the full triage pipeline: fetch CVE data, run all four
LLM analysis prompts, and produce a unified triage report.
"""

from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from .config import Config
from .llm_client import LLMClient
from .nvd_client import NVDClient
from .prompts import PromptManager

console = Console()


class VulnTriager:
    """Vulnerability triage orchestrator.

    Runs the full pipeline for each CVE:
        1. Fetch CVE data from NVD
        2. Run triage analysis prompt
        3. Run exploitation assessment prompt
        4. Generate remediation plan
        5. Write executive summary
        6. Combine into unified report
    """

    # Priority ordering for sorting
    PRIORITY_ORDER = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFORMATIONAL": 4,
    }

    def __init__(self, config: Config) -> None:
        """Initialize the triager with all required components.

        Args:
            config: Application configuration.
        """
        self.config = config
        self.nvd = NVDClient(config)
        self.llm = LLMClient(config)
        self.prompts = PromptManager(config)

    def triage_cve(self, cve_id: str) -> dict[str, Any]:
        """Full triage pipeline for a single CVE.

        Args:
            cve_id: CVE identifier (e.g., 'CVE-2024-3094').

        Returns:
            Unified triage report dict containing all analysis results.
        """
        cve_id = cve_id.upper().strip()

        # Step 1: Fetch CVE data
        console.print(f"\n[bold cyan]Fetching CVE data from NVD...[/bold cyan]", end=" ")
        try:
            cve_data = self.nvd.get_cve(cve_id)
            console.print("[green]done[/green]")
        except Exception as e:
            console.print(f"[red]failed: {e}[/red]")
            raise

        # Step 2: Triage analysis
        console.print("[bold cyan]Running triage analysis...[/bold cyan]", end=" ")
        system, user = self.prompts.get_triage_prompt(cve_data)
        triage_result = self.llm.complete_json(system, user)
        console.print("[green]done[/green]")

        # Step 3: Exploitation assessment
        console.print("[bold cyan]Running exploit assessment...[/bold cyan]", end=" ")
        system, user = self.prompts.get_exploit_prompt(cve_data)
        exploit_result = self.llm.complete_json(system, user)
        console.print("[green]done[/green]")

        # Step 4: Remediation plan
        console.print("[bold cyan]Generating remediation plan...[/bold cyan]", end=" ")
        system, user = self.prompts.get_remediation_prompt(cve_data)
        remediation_result = self.llm.complete_json(system, user)
        console.print("[green]done[/green]")

        # Step 5: Executive summary
        console.print("[bold cyan]Writing executive summary...[/bold cyan]", end=" ")
        system, user = self.prompts.get_executive_prompt(cve_data)
        executive_summary = self.llm.complete(system, user)
        console.print("[green]done[/green]")

        # Step 6: Combine into unified report
        report = {
            "cve_id": cve_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "nvd_data": cve_data,
            "triage_analysis": triage_result,
            "exploit_assessment": exploit_result,
            "remediation_plan": remediation_result,
            "executive_summary": executive_summary.strip(),
            "token_usage": self.llm.total_tokens,
        }

        return report

    def triage_batch(self, cve_ids: list[str]) -> list[dict[str, Any]]:
        """Triage multiple CVEs with progress tracking.

        Args:
            cve_ids: List of CVE identifiers.

        Returns:
            List of triage reports, sorted by priority (critical first).
        """
        results = []
        failed = []

        console.print(f"\n[bold]Processing {len(cve_ids)} CVEs...[/bold]\n")

        for i, cve_id in enumerate(cve_ids, 1):
            console.rule(f"[bold]{i}/{len(cve_ids)}: {cve_id}[/bold]")
            try:
                report = self.triage_cve(cve_id)
                results.append(report)
            except Exception as e:
                console.print(f"[red]Failed to triage {cve_id}: {e}[/red]")
                failed.append({"cve_id": cve_id, "error": str(e)})

        # Sort by triage priority
        results.sort(
            key=lambda r: self.PRIORITY_ORDER.get(
                r.get("triage_analysis", {}).get("triage_priority", "INFORMATIONAL"), 4
            )
        )

        if failed:
            console.print(f"\n[yellow]Warning: {len(failed)} CVE(s) failed to process:[/yellow]")
            for f in failed:
                console.print(f"  [red]• {f['cve_id']}: {f['error']}[/red]")

        console.print(
            f"\n[bold green]Completed: {len(results)} successful, {len(failed)} failed[/bold green]"
        )

        return results

    def triage_recent_critical(self, days: int = 7) -> list[dict[str, Any]]:
        """Fetch and triage recent critical CVEs automatically.

        Args:
            days: Number of days to look back.

        Returns:
            List of triage reports for recent critical CVEs.
        """
        console.print(
            f"\n[bold cyan]Fetching recent critical CVEs (last {days} days)...[/bold cyan]"
        )
        try:
            recent = self.nvd.get_recent_critical(days=days)
        except Exception as e:
            console.print(f"[red]Failed to fetch recent CVEs: {e}[/red]")
            return []

        if not recent:
            console.print("[yellow]No critical CVEs found in the specified timeframe.[/yellow]")
            return []

        console.print(f"[green]Found {len(recent)} critical CVEs[/green]")

        cve_ids = [cve["cve_id"] for cve in recent]
        return self.triage_batch(cve_ids)
