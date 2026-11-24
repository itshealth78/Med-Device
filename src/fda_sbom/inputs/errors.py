class UnsupportedFormat(Exception):
    """The input file is not a format this tool can read."""


class ScannerUnavailable(Exception):
    """The scanner could not produce a usable result (missing, timed out,
    failed, or unusable output). The caller records a gap, not a crash."""


class LlmUnavailable(Exception):
    """The LLM provider call failed. The message carries only a constant text and the
    SDK exception class name, never the SDK's message. The caller records an
    unsupported_input gap for that document, not a crash."""


class MissingApiKey(Exception):
    """The API key for the selected LLM provider is not set in the environment."""


class ComponentLimitExceeded(Exception):
    """The input holds more components than the caller's budget allows. Raised BEFORE the
    components are built, so a hostile file cannot consume memory in proportion to its
    entry count. Constant message; never an UnsupportedFormat (the file may be valid)."""

    def __init__(self):
        super().__init__("component limit exceeded")
