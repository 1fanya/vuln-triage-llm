"""Prompt template management for the LLM Vulnerability Triage Tool.

Loads prompt templates from the prompts/ directory and formats them
with CVE data for sending to the LLM.
"""

from pathlib import Path
from typing import Any

from .config import Config


class PromptManager:
    """Loads and formats prompt templates for CVE triage analysis.

    Each prompt file uses the delimiter '---USER_PROMPT---' to separate
    the system prompt from the user prompt template.
    """

    DELIMITER = "---USER_PROMPT---"

    def __init__(self, config: Config) -> None:
        """Initialize with configuration.

        Args:
            config: Application configuration with prompts_dir path.
        """
        self.prompts_dir = config.prompts_dir

    def _load_template(self, filename: str) -> tuple[str, str]:
        """Load a prompt template file and split into system/user prompts.

        Args:
            filename: Name of the template file in the prompts/ directory.

        Returns:
            Tuple of (system_prompt, user_prompt_template).

        Raises:
            FileNotFoundError: If the template file doesn't exist.
        """
        filepath = self.prompts_dir / filename
        content = filepath.read_text(encoding="utf-8")

        if self.DELIMITER in content:
            parts = content.split(self.DELIMITER, 1)
            system_prompt = parts[0].strip()
            user_template = parts[1].strip()
        else:
            # If no delimiter, entire content is the user prompt
            system_prompt = ""
            user_template = content.strip()

        return system_prompt, user_template

    def _format_cve_data(self, cve_data: dict[str, Any]) -> dict[str, str]:
        """Convert CVE data dict into string values suitable for prompt formatting.

        Args:
            cve_data: Structured CVE data from NVDClient.

        Returns:
            Dict with string values for template substitution.
        """
        # Format affected products as readable list
        products = cve_data.get("affected_products", [])
        products_str = ", ".join(products) if products else "Not specified"

        # Format CWEs
        cwes = cve_data.get("cwes", [])
        cwes_str = ", ".join(cwes) if cwes else "Not specified"

        # Format references
        refs = cve_data.get("references", [])
        refs_str = "\n".join(
            f"  - {r['url']} ({', '.join(r.get('tags', []))})" for r in refs[:10]
        ) if refs else "None available"

        return {
            "cve_id": cve_data.get("cve_id", "Unknown"),
            "description": cve_data.get("description", "No description available"),
            "cvss_score": str(cve_data.get("cvss_score", "N/A")),
            "cvss_vector": cve_data.get("cvss_vector", "N/A"),
            "cvss_severity": cve_data.get("cvss_severity", "UNKNOWN"),
            "cwes": cwes_str,
            "affected_products": products_str,
            "published_date": cve_data.get("published_date", "Unknown"),
            "last_modified_date": cve_data.get("last_modified_date", "Unknown"),
            "references": refs_str,
            "known_exploited": str(cve_data.get("known_exploited", False)),
        }

    def get_triage_prompt(self, cve_data: dict[str, Any]) -> tuple[str, str]:
        """Get formatted triage analysis prompts.

        Args:
            cve_data: Structured CVE data from NVDClient.

        Returns:
            Tuple of (system_prompt, formatted_user_prompt).
        """
        system, user_template = self._load_template("triage_system.txt")
        formatted = self._format_cve_data(cve_data)
        user_prompt = user_template.format(**formatted)
        return system, user_prompt

    def get_exploit_prompt(self, cve_data: dict[str, Any]) -> tuple[str, str]:
        """Get formatted exploitation assessment prompts.

        Args:
            cve_data: Structured CVE data from NVDClient.

        Returns:
            Tuple of (system_prompt, formatted_user_prompt).
        """
        system, user_template = self._load_template("exploit_assessment.txt")
        formatted = self._format_cve_data(cve_data)
        user_prompt = user_template.format(**formatted)
        return system, user_prompt

    def get_remediation_prompt(self, cve_data: dict[str, Any]) -> tuple[str, str]:
        """Get formatted remediation plan prompts.

        Args:
            cve_data: Structured CVE data from NVDClient.

        Returns:
            Tuple of (system_prompt, formatted_user_prompt).
        """
        system, user_template = self._load_template("remediation.txt")
        formatted = self._format_cve_data(cve_data)
        user_prompt = user_template.format(**formatted)
        return system, user_prompt

    def get_executive_prompt(self, cve_data: dict[str, Any]) -> tuple[str, str]:
        """Get formatted executive summary prompts.

        Args:
            cve_data: Structured CVE data from NVDClient.

        Returns:
            Tuple of (system_prompt, formatted_user_prompt).
        """
        system, user_template = self._load_template("executive_summary.txt")
        formatted = self._format_cve_data(cve_data)
        user_prompt = user_template.format(**formatted)
        return system, user_prompt
