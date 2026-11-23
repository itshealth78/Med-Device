from types import SimpleNamespace

import pytest

from fda_sbom.inputs.errors import LlmUnavailable, MissingApiKey
from fda_sbom.inputs.llm_clients import AnthropicClient, GeminiClient, make_client

SECRET = "sk-test-SECRET-123"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ("LLM_PROVIDER", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(var, raising=False)


class StubMessages:
    def __init__(self, error=None, blocks=None):
        self.calls, self.error = [], error
        self.blocks = blocks if blocks is not None else [SimpleNamespace(type="text", text="[]")]

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return SimpleNamespace(content=self.blocks)


class StubModels:
    def __init__(self, error=None, text="[]"):
        self.calls, self.error, self.text = [], error, text

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return SimpleNamespace(text=self.text)


def test_make_client_selects_provider(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET)
    monkeypatch.setenv("GEMINI_API_KEY", SECRET)
    assert isinstance(make_client(), AnthropicClient)
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    assert isinstance(make_client(), GeminiClient)
    assert isinstance(make_client("anthropic"), AnthropicClient)


def test_unknown_provider_rejected():
    with pytest.raises(ValueError):
        make_client("openai")  # type: ignore[arg-type]


@pytest.mark.parametrize("provider,var", [("anthropic", "ANTHROPIC_API_KEY"),
                                          ("gemini", "GEMINI_API_KEY")])
def test_missing_key_raises_missing_api_key(provider, var):
    with pytest.raises(MissingApiKey, match=var):
        make_client(provider)


def test_missing_key_checked_for_selected_provider_only(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET)
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    with pytest.raises(MissingApiKey):
        make_client()


def test_anthropic_request_shape():
    sdk = SimpleNamespace(messages=StubMessages())
    assert AnthropicClient(sdk=sdk).complete("SYS", "DOC") == "[]"
    call = sdk.messages.calls[0]
    assert call["model"] == "claude-sonnet-5-5"
    assert call["system"] == "SYS"
    assert call["messages"] == [{"role": "user", "content": "DOC"}]
    assert call["timeout"] == 60
    assert call["max_tokens"] == 16000
    assert call["output_config"] == {"effort": "low"}


def test_gemini_client_sends_document_as_user_content():
    sdk = SimpleNamespace(models=StubModels())
    assert GeminiClient(sdk=sdk).complete("SYS", "DOC") == "[]"
    call = sdk.models.calls[0]
    assert call["model"] == "gemini-3.8-flash"
    assert call["contents"] == "DOC"
    config = call["config"]
    assert config.system_instruction == "SYS"
    assert config.temperature == 0
    assert config.max_output_tokens == 16000
    assert config.thinking_config.thinking_level.value == "LOW"


def test_gemini_timeout_is_sixty_seconds(monkeypatch):
    client = GeminiClient(api_key=SECRET)
    assert client._sdk._api_client._http_options.timeout == 60000


@pytest.mark.parametrize("make", [
    lambda err: AnthropicClient(sdk=SimpleNamespace(messages=StubMessages(error=err))),
    lambda err: GeminiClient(sdk=SimpleNamespace(models=StubModels(error=err))),
])
def test_provider_error_raises_llm_unavailable(make):
    class FakeSdkError(Exception):
        pass

    client = make(FakeSdkError(f"request failed for key {SECRET} body=confidential"))
    with pytest.raises(LlmUnavailable) as info:
        client.complete("s", "u")
    text = str(info.value)
    assert "FakeSdkError" in text
    assert SECRET not in text and "confidential" not in text


@pytest.mark.parametrize("client", [
    AnthropicClient(sdk=SimpleNamespace(messages=StubMessages(blocks=[]))),
    GeminiClient(sdk=SimpleNamespace(models=StubModels(text=""))),
])
def test_empty_response_is_unavailable_not_empty_success(client):
    with pytest.raises(LlmUnavailable):
        client.complete("s", "u")


def test_key_not_in_client_repr_or_missing_key_error(monkeypatch):
    client = AnthropicClient(api_key=SECRET)
    assert SECRET not in repr(vars(client)).replace(repr(client._sdk), "")
    assert SECRET not in str(MissingApiKey("ANTHROPIC_API_KEY is not set"))
