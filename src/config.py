"""Configuration and environment handling for the LLM Vulnerability Triage Tool."""

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


@dataclass
class Config:
    """Application configuration loaded from environment variables.

    Attributes:
        llm_provider: LLM provider name (anthropic, openai, ollama).
        anthropic_api_key: API key for Anthropic Claude.
        openai_api_key: API key for OpenAI.
        nvd_api_key: Optional API key for NVD (higher rate limits).
        project_root: Root directory of the project.
        cache_dir: Directory for caching NVD API responses.
        reports_dir: Directory for saving generated reports.
        prompts_dir: Directory containing prompt template files.
    """

    llm_provider: str = "anthropic"
    anthropic_api_key: str = ""
    openai_api_key: str = ""
    nvd_api_key: str = ""
    project_root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    cache_dir: Path = field(default=None)
    reports_dir: Path = field(default=None)
    prompts_dir: Path = field(default=None)

    def __post_init__(self) -> None:
        """Set derived paths and ensure directories exist."""
        if self.cache_dir is None:
            self.cache_dir = self.project_root / ".cache"
        if self.reports_dir is None:
            self.reports_dir = self.project_root / "reports"
        if self.prompts_dir is None:
            self.prompts_dir = self.project_root / "prompts"

        # Create directories
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


def load_config(env_path: Path | None = None) -> Config:
    """Load configuration from .env file and environment variables.

    Args:
        env_path: Optional explicit path to .env file.

    Returns:
        Populated Config instance.
    """
    if env_path:
        load_dotenv(env_path)
    else:
        # Try to find .env relative to this file's project root
        project_root = Path(__file__).resolve().parent.parent
        load_dotenv(project_root / ".env")

    return Config(
        llm_provider=os.getenv("LLM_PROVIDER", "anthropic").lower(),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", ""),
        openai_api_key=os.getenv("OPENAI_API_KEY", ""),
        nvd_api_key=os.getenv("NVD_API_KEY", ""),
    )
