import os
from typing import Literal, Protocol

from fda_sbom.inputs.errors import LlmUnavailable, MissingApiKey

TIMEOUT_SECONDS = 60
MAX_OUTPUT_TOKENS = 16000
_KEY_VARS = {"anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY"}


class LlmClient(Protocol):
    def complete(self, system: str, user: str) -> str: ...


def _api_key(provider: str, api_key: str | None) -> str:
    key = api_key or os.environ.get(_KEY_VARS[provider])
    if not key:
        raise MissingApiKey(f"{_KEY_VARS[provider]} is not set")
    return key


def _unavailable(provider: str, error: Exception) -> LlmUnavailable:
    # the SDK's message may carry request details: only the class name is reported
    return LlmUnavailable(f"{provider} request failed ({type(error).__name__})")


class AnthropicClient:
    """The installed SDK (anthropic 2.x) has no `temperature` parameter on
    messages.create, so none is sent; effort "low" is its low-thinking control."""

    def __init__(self, model: str = "claude-sonnet-5-5", api_key: str | None = None,
                 sdk: object | None = None):
        self.model = model
        if sdk is None:
            import anthropic
            sdk = anthropic.Anthropic(api_key=_api_key("anthropic", api_key),
                                      timeout=TIMEOUT_SECONDS, max_retries=1)
        self._sdk = sdk

    def complete(self, system: str, user: str) -> str:
        try:
            response = self._sdk.messages.create(
                model=self.model, max_tokens=MAX_OUTPUT_TOKENS, system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": "low"}, timeout=TIMEOUT_SECONDS)
            text = "".join(b.text for b in response.content if getattr(b, "type", "") == "text")
        except Exception as e:
            raise _unavailable("anthropic", e) from None
        if not text.strip():
            raise LlmUnavailable("anthropic returned no text")
        return text


class GeminiClient:
    def __init__(self, model: str = "gemini-3.8-flash", api_key: str | None = None,
                 sdk: object | None = None):
        self.model = model
        if sdk is None:
            from google import genai
            from google.genai import types
            sdk = genai.Client(
                api_key=_api_key("gemini", api_key),
                http_options=types.HttpOptions(timeout=TIMEOUT_SECONDS * 1000))  # milliseconds
        self._sdk = sdk

    def complete(self, system: str, user: str) -> str:
        try:
            from google.genai import types
            config = types.GenerateContentConfig(
                system_instruction=system, temperature=0, max_output_tokens=MAX_OUTPUT_TOKENS,
                thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.LOW))
            response = self._sdk.models.generate_content(
                model=self.model, contents=user, config=config)
            text = response.text or ""
        except Exception as e:
            raise _unavailable("gemini", e) from None
        if not text.strip():
            raise LlmUnavailable("gemini returned no text")
        return text


def make_client(provider: Literal["anthropic", "gemini"] | None = None) -> LlmClient:
    """Client for the provider (default: LLM_PROVIDER, else anthropic). Raises
    MissingApiKey right here when the key is absent, so the pipeline fails at startup."""
    provider = provider or os.environ.get("LLM_PROVIDER") or "anthropic"
    if provider == "anthropic":
        return AnthropicClient()
    if provider == "gemini":
        return GeminiClient()
    raise ValueError("unsupported LLM provider: use 'anthropic' or 'gemini'")
