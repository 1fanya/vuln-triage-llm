"""Tests for prompt templates and output parsing.

Tests validate:
    - Prompt templates load and format correctly
    - JSON output schemas contain all required fields
    - Edge cases: missing CVSS, unknown CVEs, partial data
    - LLM JSON parser handles various response formats

No live API calls — uses mock/fixture CVE data throughout.
"""

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import Config
from src.prompts import PromptManager
from src.llm_client import LLMClient


# ------------------------------------------------------------------ #
#  Fixtures                                                           #
# ------------------------------------------------------------------ #

@pytest.fixture
def config():
    """Create a test configuration."""
    project_root = Path(__file__).resolve().parent.parent
    return Config(
        llm_provider="anthropic",
        anthropic_api_key="test-key",
        openai_api_key="test-key",
        nvd_api_key="",
        project_root=project_root,
    )


@pytest.fixture
def prompt_manager(config):
    """Create a PromptManager instance."""
    return PromptManager(config)


@pytest.fixture
def sample_cve_full():
    """Full CVE data for testing — CVE-2024-3094 (XZ Utils backdoor)."""
    return {
        "cve_id": "CVE-2024-3094",
        "description": (
            "Malicious code was discovered in the upstream tarballs of xz, starting "
            "with version 5.6.0. Through a series of complex obfuscations, the "
            "liblzma build process extracts a prebuilt object file that modifies "
            "specific functions in the code. This results in a modified liblzma "
            "library that can be used by any software linked against it, intercepting "
            "and modifying data interaction with this library."
        ),
        "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cvss_severity": "CRITICAL",
        "cwes": ["CWE-506"],
        "affected_products": [
            "tukaani:xz:5.6.0",
            "tukaani:xz:5.6.1",
        ],
        "published_date": "2024-03-29T17:15:00.000",
        "last_modified_date": "2024-03-29T17:15:00.000",
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094", "source": "nvd", "tags": ["Vendor Advisory"]},
            {"url": "https://www.openwall.com/lists/oss-security/2024/03/29/4", "source": "oss-security", "tags": ["Mailing List"]},
        ],
        "known_exploited": True,
    }


@pytest.fixture
def sample_cve_minimal():
    """CVE data with minimal/missing fields."""
    return {
        "cve_id": "CVE-2099-99999",
        "description": "A test vulnerability with missing data.",
        "cvss_score": None,
        "cvss_vector": "",
        "cvss_severity": "UNKNOWN",
        "cwes": [],
        "affected_products": [],
        "published_date": "",
        "last_modified_date": "",
        "references": [],
        "known_exploited": False,
    }


@pytest.fixture
def sample_triage_json():
    """Sample valid triage JSON response."""
    return {
        "cve_id": "CVE-2024-3094",
        "triage_priority": "CRITICAL",
        "exploitation_likelihood": "ACTIVELY_EXPLOITED",
        "attack_complexity": "Low - supply chain attack via compromised upstream package",
        "impact_summary": (
            "Backdoor in xz/liblzma allows unauthorized remote code execution "
            "via SSH on affected Linux systems. Complete system compromise is possible."
        ),
        "affected_systems": ["Linux servers", "SSH daemons", "Build systems"],
        "recommended_actions": [
            "Downgrade xz-utils to 5.4.x immediately",
            "Audit systems for indicators of compromise",
            "Review SSH logs for anomalous connections",
        ],
        "compensating_controls": [
            "Block inbound SSH from untrusted sources",
            "Monitor for unusual process activity",
        ],
        "time_to_remediate": "IMMEDIATE",
        "confidence": "HIGH",
        "reasoning": "Supply chain attack with active exploitation and maximum CVSS score.",
    }


@pytest.fixture
def sample_exploit_json():
    """Sample valid exploitation assessment JSON response."""
    return {
        "public_exploit_available": True,
        "actively_exploited": True,
        "skill_level_required": "LOW",
        "preconditions": [
            "Target must be running xz-utils 5.6.0 or 5.6.1",
            "SSH daemon must be linked against affected liblzma",
        ],
        "blast_radius": "Complete system compromise with remote code execution",
        "exploit_maturity": "WEAPONIZED",
    }


# ------------------------------------------------------------------ #
#  Prompt Template Tests                                              #
# ------------------------------------------------------------------ #

class TestPromptTemplates:
    """Test prompt template loading and formatting."""

    def test_triage_prompt_loads(self, prompt_manager, sample_cve_full):
        """Test that triage prompt template loads and formats correctly."""
        system, user = prompt_manager.get_triage_prompt(sample_cve_full)
        assert system, "System prompt should not be empty"
        assert "CVE-2024-3094" in user
        assert "10.0" in user
        assert "CRITICAL" in user or "critical" in user.lower()

    def test_exploit_prompt_loads(self, prompt_manager, sample_cve_full):
        """Test that exploitation assessment prompt loads correctly."""
        system, user = prompt_manager.get_exploit_prompt(sample_cve_full)
        assert system, "System prompt should not be empty"
        assert "CVE-2024-3094" in user

    def test_remediation_prompt_loads(self, prompt_manager, sample_cve_full):
        """Test that remediation prompt loads correctly."""
        system, user = prompt_manager.get_remediation_prompt(sample_cve_full)
        assert system, "System prompt should not be empty"
        assert "CVE-2024-3094" in user

    def test_executive_prompt_loads(self, prompt_manager, sample_cve_full):
        """Test that executive summary prompt loads correctly."""
        system, user = prompt_manager.get_executive_prompt(sample_cve_full)
        assert system, "System prompt should not be empty"
        assert "CVE-2024-3094" in user

    def test_prompt_with_minimal_data(self, prompt_manager, sample_cve_minimal):
        """Test that prompts handle missing/None data gracefully."""
        system, user = prompt_manager.get_triage_prompt(sample_cve_minimal)
        assert "CVE-2099-99999" in user
        assert "N/A" in user or "Not specified" in user

    def test_prompt_with_empty_products(self, prompt_manager, sample_cve_minimal):
        """Test that empty affected products list renders correctly."""
        system, user = prompt_manager.get_triage_prompt(sample_cve_minimal)
        assert "Not specified" in user

    def test_prompt_with_empty_cwes(self, prompt_manager, sample_cve_minimal):
        """Test that empty CWE list renders correctly."""
        system, user = prompt_manager.get_exploit_prompt(sample_cve_minimal)
        assert "Not specified" in user


# ------------------------------------------------------------------ #
#  JSON Output Schema Tests                                           #
# ------------------------------------------------------------------ #

class TestOutputSchemas:
    """Test that JSON outputs contain all required fields."""

    TRIAGE_REQUIRED_FIELDS = [
        "cve_id", "triage_priority", "exploitation_likelihood",
        "attack_complexity", "impact_summary", "affected_systems",
        "recommended_actions", "compensating_controls",
        "time_to_remediate", "confidence", "reasoning",
    ]

    EXPLOIT_REQUIRED_FIELDS = [
        "public_exploit_available", "actively_exploited",
        "skill_level_required", "preconditions",
        "blast_radius", "exploit_maturity",
    ]

    REMEDIATION_REQUIRED_FIELDS = [
        "immediate_actions", "short_term_mitigations",
        "long_term_fixes", "verification_steps", "rollback_plan",
    ]

    def test_triage_schema_complete(self, sample_triage_json):
        """Verify triage JSON output has all required fields."""
        for field in self.TRIAGE_REQUIRED_FIELDS:
            assert field in sample_triage_json, f"Missing required field: {field}"

    def test_triage_priority_valid(self, sample_triage_json):
        """Verify triage priority is one of the valid values."""
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
        assert sample_triage_json["triage_priority"] in valid

    def test_exploitation_likelihood_valid(self, sample_triage_json):
        """Verify exploitation likelihood is a valid value."""
        valid = {"ACTIVELY_EXPLOITED", "HIGH", "MODERATE", "LOW", "THEORETICAL"}
        assert sample_triage_json["exploitation_likelihood"] in valid

    def test_time_to_remediate_valid(self, sample_triage_json):
        """Verify time to remediate is a valid value."""
        valid = {"IMMEDIATE", "24_HOURS", "7_DAYS", "30_DAYS", "NEXT_CYCLE"}
        assert sample_triage_json["time_to_remediate"] in valid

    def test_exploit_schema_complete(self, sample_exploit_json):
        """Verify exploitation assessment JSON has all required fields."""
        for field in self.EXPLOIT_REQUIRED_FIELDS:
            assert field in sample_exploit_json, f"Missing required field: {field}"

    def test_exploit_maturity_valid(self, sample_exploit_json):
        """Verify exploit maturity is a valid value."""
        valid = {"WEAPONIZED", "POC", "THEORETICAL", "UNKNOWN"}
        assert sample_exploit_json["exploit_maturity"] in valid

    def test_recommended_actions_is_list(self, sample_triage_json):
        """Verify recommended actions is a list."""
        assert isinstance(sample_triage_json["recommended_actions"], list)
        assert len(sample_triage_json["recommended_actions"]) > 0

    def test_preconditions_is_list(self, sample_exploit_json):
        """Verify preconditions is a list."""
        assert isinstance(sample_exploit_json["preconditions"], list)


# ------------------------------------------------------------------ #
#  JSON Parser Tests                                                  #
# ------------------------------------------------------------------ #

class TestJsonParser:
    """Test the LLM response JSON parser handles various formats."""

    def test_parse_raw_json(self):
        """Test parsing clean JSON."""
        raw = '{"key": "value", "num": 42}'
        result = LLMClient._parse_json_response(raw)
        assert result == {"key": "value", "num": 42}

    def test_parse_json_in_code_block(self):
        """Test parsing JSON wrapped in markdown code blocks."""
        raw = '```json\n{"key": "value"}\n```'
        result = LLMClient._parse_json_response(raw)
        assert result == {"key": "value"}

    def test_parse_json_with_surrounding_text(self):
        """Test parsing JSON with extra text before/after."""
        raw = 'Here is the analysis:\n{"key": "value"}\nEnd of analysis.'
        result = LLMClient._parse_json_response(raw)
        assert result == {"key": "value"}

    def test_parse_invalid_json_raises(self):
        """Test that completely invalid JSON raises RuntimeError."""
        raw = "This is not JSON at all."
        with pytest.raises(RuntimeError, match="Could not parse JSON"):
            LLMClient._parse_json_response(raw)

    def test_parse_complex_json(self, sample_triage_json):
        """Test parsing a full triage response."""
        raw = json.dumps(sample_triage_json)
        result = LLMClient._parse_json_response(raw)
        assert result["cve_id"] == "CVE-2024-3094"
        assert result["triage_priority"] == "CRITICAL"


# ------------------------------------------------------------------ #
#  Config Tests                                                       #
# ------------------------------------------------------------------ #

class TestConfig:
    """Test configuration loading."""

    def test_default_config(self, config):
        """Test default configuration values."""
        assert config.llm_provider == "anthropic"
        assert config.cache_dir.exists()
        assert config.reports_dir.exists()

    def test_prompts_dir_exists(self, config):
        """Test that prompts directory exists."""
        assert config.prompts_dir.exists()

    def test_all_prompt_files_exist(self, config):
        """Test that all required prompt template files exist."""
        required = [
            "triage_system.txt",
            "exploit_assessment.txt",
            "remediation.txt",
            "executive_summary.txt",
        ]
        for filename in required:
            filepath = config.prompts_dir / filename
            assert filepath.exists(), f"Missing prompt file: {filename}"
