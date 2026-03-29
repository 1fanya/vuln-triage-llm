"""LLM API wrapper supporting multiple providers.

Supports Anthropic Claude, OpenAI GPT, and Ollama local models.
Includes retry logic, token usage tracking, and JSON response parsing.
"""

import json
import re
import time
from typing import Any

from rich.console import Console

from .config import Config

console = Console()


class LLMClient:
    """Multi-provider LLM client with retry logic and token tracking.

    Supported providers:
        - anthropic: Claude claude-sonnet-4-20250514 (preferred)
        - openai: GPT-4o (fallback)
        - ollama: llama3 (offline fallback)
    """

    # Provider-specific model defaults
    MODELS = {
        "anthropic": "claude-sonnet-4-20250514",
        "openai": "gpt-4o",
        "ollama": "llama3",
    }

    def __init__(self, config: Config) -> None:
        """Initialize LLM client with configured provider.

        Args:
            config: Application configuration with API keys and provider.

        Raises:
            ValueError: If the provider is unsupported.
        """
        self.provider = config.llm_provider
        self.config = config
        self._client: Any = None
        self._total_input_tokens = 0
        self._total_output_tokens = 0

        if self.provider not in self.MODELS:
            raise ValueError(
                f"Unsupported LLM provider: '{self.provider}'. "
                f"Supported: {', '.join(self.MODELS.keys())}"
            )

        self._init_client()

    def _init_client(self) -> None:
        """Initialize the provider-specific client library."""
        if self.provider == "anthropic":
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=self.config.anthropic_api_key)
            except ImportError:
                raise ImportError("Install the 'anthropic' package: pip install anthropic")
            except Exception as e:
                raise ConnectionError(f"Failed to initialize Anthropic client: {e}")

        elif self.provider == "openai":
            try:
                import openai
                self._client = openai.OpenAI(api_key=self.config.openai_api_key)
            except ImportError:
                raise ImportError("Install the 'openai' package: pip install openai")
            except Exception as e:
                raise ConnectionError(f"Failed to initialize OpenAI client: {e}")

        elif self.provider == "ollama":
            try:
                import requests
                # Verify Ollama is running
                response = requests.get("http://localhost:11434/api/tags", timeout=5)
                response.raise_for_status()
            except Exception:
                raise ConnectionError(
                    "Ollama is not running. Start it with: ollama serve"
                )

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.2,
        max_tokens: int = 2000,
    ) -> str:
        """Send a prompt and return the text response.

        Args:
            system_prompt: System instruction prompt.
            user_prompt: User message prompt.
            temperature: Sampling temperature (0.0–1.0). Low for consistency.
            max_tokens: Maximum tokens in the response.

        Returns:
            LLM response text.

        Raises:
            RuntimeError: If all retry attempts fail.
        """
        last_error: Exception | None = None

        for attempt in range(3):
            try:
                if attempt > 0:
                    wait = 2 ** attempt
                    console.print(f"  [dim]Retrying in {wait}s (attempt {attempt + 1}/3)...[/dim]")
                    time.sleep(wait)

                response_text, input_tokens, output_tokens = self._call_provider(
                    system_prompt, user_prompt, temperature, max_tokens
                )

                # Track tokens
                self._total_input_tokens += input_tokens
                self._total_output_tokens += output_tokens
                console.print(
                    f"  [dim]Tokens: {input_tokens} in / {output_tokens} out[/dim]"
                )

                return response_text

            except Exception as e:
                last_error = e
                console.print(f"  [red]Error: {e}[/red]")

        raise RuntimeError(
            f"LLM request failed after 3 attempts: {last_error}"
        )

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.2,
        max_tokens: int = 2000,
    ) -> dict[str, Any]:
        """Send a prompt expecting a JSON response and parse it.

        Args:
            system_prompt: System instruction prompt.
            user_prompt: User message prompt.
            temperature: Sampling temperature.
            max_tokens: Maximum tokens in the response.

        Returns:
            Parsed JSON dict from the LLM response.

        Raises:
            RuntimeError: If the response cannot be parsed as JSON.
        """
        response = self.complete(system_prompt, user_prompt, temperature, max_tokens)
        return self._parse_json_response(response)

    @property
    def total_tokens(self) -> dict[str, int]:
        """Get cumulative token usage statistics.

        Returns:
            Dict with 'input', 'output', and 'total' token counts.
        """
        return {
            "input": self._total_input_tokens,
            "output": self._total_output_tokens,
            "total": self._total_input_tokens + self._total_output_tokens,
        }

    # ------------------------------------------------------------------ #
    #  Provider-specific implementations                                  #
    # ------------------------------------------------------------------ #

    def _call_provider(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        max_tokens: int,
    ) -> tuple[str, int, int]:
        """Dispatch to the appropriate provider.

        Returns:
            Tuple of (response_text, input_tokens, output_tokens).
        """
        if self.provider == "anthropic":
            return self._call_anthropic(system_prompt, user_prompt, temperature, max_tokens)
        elif self.provider == "openai":
            return self._call_openai(system_prompt, user_prompt, temperature, max_tokens)
        elif self.provider == "ollama":
            return self._call_ollama(system_prompt, user_prompt, temperature, max_tokens)
        else:
            raise ValueError(f"Unsupported provider: {self.provider}")

    def _call_anthropic(
        self, system_prompt: str, user_prompt: str, temperature: float, max_tokens: int
    ) -> tuple[str, int, int]:
        """Call the Anthropic Claude API."""
        message = self._client.messages.create(
            model=self.MODELS["anthropic"],
            max_tokens=max_tokens,
            temperature=temperature,
            system=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
        )
        text = message.content[0].text
        input_tokens = message.usage.input_tokens
        output_tokens = message.usage.output_tokens
        return text, input_tokens, output_tokens

    def _call_openai(
        self, system_prompt: str, user_prompt: str, temperature: float, max_tokens: int
    ) -> tuple[str, int, int]:
        """Call the OpenAI API."""
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})

        response = self._client.chat.completions.create(
            model=self.MODELS["openai"],
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        text = response.choices[0].message.content
        usage = response.usage
        return text, usage.prompt_tokens, usage.completion_tokens

    def _call_ollama(
        self, system_prompt: str, user_prompt: str, temperature: float, max_tokens: int
    ) -> tuple[str, int, int]:
        """Call the local Ollama API."""
        import requests

        payload = {
            "model": self.MODELS["ollama"],
            "messages": [],
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens,
            },
        }
        if system_prompt:
            payload["messages"].append({"role": "system", "content": system_prompt})
        payload["messages"].append({"role": "user", "content": user_prompt})

        response = requests.post(
            "http://localhost:11434/api/chat",
            json=payload,
            timeout=120,
        )
        response.raise_for_status()
        data = response.json()

        text = data.get("message", {}).get("content", "")
        # Ollama doesn't always report token counts
        input_tokens = data.get("prompt_eval_count", 0)
        output_tokens = data.get("eval_count", 0)
        return text, input_tokens, output_tokens

    # ------------------------------------------------------------------ #
    #  JSON Parsing                                                       #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _parse_json_response(response: str) -> dict[str, Any]:
        """Parse JSON from an LLM response, handling common formatting issues.

        Handles:
            - Raw JSON
            - JSON wrapped in markdown code blocks
            - Extra text before/after JSON

        Args:
            response: Raw LLM response text.

        Returns:
            Parsed dict.

        Raises:
            RuntimeError: If JSON cannot be extracted.
        """
        # Try direct parse
        try:
            return json.loads(response)
        except json.JSONDecodeError:
            pass

        # Try extracting from markdown code blocks
        code_block_match = re.search(r"```(?:json)?\s*\n(.*?)\n```", response, re.DOTALL)
        if code_block_match:
            try:
                return json.loads(code_block_match.group(1))
            except json.JSONDecodeError:
                pass

        # Try finding JSON object in the response
        brace_match = re.search(r"\{.*\}", response, re.DOTALL)
        if brace_match:
            try:
                return json.loads(brace_match.group(0))
            except json.JSONDecodeError:
                pass

        raise RuntimeError(
            f"Could not parse JSON from LLM response. Raw response:\n{response[:500]}"
        )
