"""The one gateway to AI models (Requirements 11 and 22).

This is the only module that imports an LLM client library (`openai`, `anthropic`).
Every other module talks to a model through `AIAdapter.call`. The adapter:

- picks the provider by name from `Settings` (never from code),
- applies a timeout to every call,
- parses the reply as JSON and checks it against a JSON Schema, retrying on failure,
- cuts every free-text string to `ai_response_max_chars`,
- never logs the API key.

It also holds the untrusted-data boundary helpers (nonce, neutralise, wrap, verify) used
by the Hunter and the Devil's Advocate. Prompt texts are in `gulyabani/court/prompts/`.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The OpenAI and Anthropic wrappers are thin and were never run against a live service
  in the tests. Only the fake provider is exercised.
- A timed-out call is abandoned, not killed. Its worker thread ends when the provider
  library's own timeout (set to the same value) fires.
- `llm_max_retries` counts retries after the first attempt, so one call makes at most
  `llm_max_retries + 1` attempts. A timeout is not retried.
- Length caps cut strings by characters; they can cut a word or a quote in half.
- A reply wrapped in a Markdown code fence is accepted; any other text around the
  JSON makes the attempt fail.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import sys
import unicodedata
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from typing import Any

import jsonschema

from gulyabani.config import Settings, redact_secrets
from gulyabani.constants import NONCE_BYTES
from gulyabani.court.prompts import load_prompt
from gulyabani.models import GulyabaniError

log = logging.getLogger(__name__)

MIN_MAX_TOKENS = 1
MAX_MAX_TOKENS = 32_768
MIN_NONCE_HEX_CHARS = 24  # 96 bits (Req 22.1)
MARKER_REPLACEMENT = "[marker-like text removed]"
OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1"

SYSTEM_PROMPT_PREFIX = load_prompt("untrusted_data_system_prefix")
UNTRUSTED_DATA_NOTICE = load_prompt("untrusted_data_notice")
JSON_SCHEMA_INSTRUCTION = load_prompt("json_schema_instruction")


# --- errors ----------------------------------------------------------------------------------


class AIAdapterError(GulyabaniError):
    """Any failure to get a usable answer from the AI. Callers fall back to Stage 1."""


class AIAdapterTimeoutError(AIAdapterError):
    """A provider call took longer than `llm_timeout_s`."""


class AIAdapterSchemaError(AIAdapterError):
    """No reply matched the schema after all attempts."""


class AIAdapterProviderError(AIAdapterError):
    """The provider failed (network, login, quota). The message never holds the API key."""


class AIAdapterConfigError(AIAdapterError):
    """The provider name or model is missing or unknown."""


class BoundaryError(GulyabaniError):
    """The untrusted-data markers in a prompt are not exactly one BEGIN and one END (Req 22.4)."""


# --- providers ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class ProviderRequest:
    model: str
    system_prompt: str
    user_prompt: str
    max_tokens: int
    timeout_s: int


Provider = Callable[[ProviderRequest], str]
ProviderFactory = Callable[[Settings], Provider]


def _api_key(settings: Settings, provider: str) -> str:
    key = settings.llm_api_key.get_secret_value()
    if not key:
        raise AIAdapterConfigError(f"LLM_API_KEY is not set, so the {provider} provider cannot be used.")
    return key


def openai_base_url(settings: Settings) -> str:
    """The base URL for the "openai" provider: LLM_BASE_URL when set, otherwise the OpenAI default.

    It is always passed explicitly, so the client library never picks an address from OPENAI_BASE_URL.
    LLM_BASE_URL was already checked when the settings were loaded (`config.check_llm_base_url`).
    """
    return settings.llm_base_url.strip() or OPENAI_DEFAULT_BASE_URL


def _openai_provider(settings: Settings) -> Provider:
    def call(request: ProviderRequest) -> str:
        import openai  # the only place this library is imported

        client = openai.OpenAI(
            api_key=_api_key(settings, "openai"), base_url=openai_base_url(settings),
            timeout=request.timeout_s, max_retries=0,
        )
        options: dict[str, Any] = {}
        if settings.llm_json_mode:
            options["response_format"] = {"type": "json_object"}
        try:
            reply = client.chat.completions.create(
                model=request.model,
                max_tokens=request.max_tokens,
                messages=[
                    {"role": "system", "content": request.system_prompt},
                    {"role": "user", "content": request.user_prompt},
                ],
                **options,
            )
        except openai.APITimeoutError as exc:
            raise TimeoutError(str(exc)) from None
        return reply.choices[0].message.content or ""

    return call


def _anthropic_provider(settings: Settings) -> Provider:
    def call(request: ProviderRequest) -> str:
        import anthropic  # the only place this library is imported

        client = anthropic.Anthropic(
            api_key=_api_key(settings, "anthropic"), timeout=request.timeout_s, max_retries=0
        )
        try:
            reply = client.messages.create(
                model=request.model,
                max_tokens=request.max_tokens,
                system=request.system_prompt,
                messages=[{"role": "user", "content": request.user_prompt}],
            )
        except anthropic.APITimeoutError as exc:
            raise TimeoutError(str(exc)) from None
        return "".join(block.text for block in reply.content if getattr(block, "type", "") == "text")

    return call


# New providers are added here and nowhere else.
DEFAULT_PROVIDERS: dict[str, ProviderFactory] = {
    "openai": _openai_provider,
    "anthropic": _anthropic_provider,
}


# --- reply handling -----------------------------------------------------------------------------


def parse_json_object(text: str) -> Any:
    """Parse a model reply as JSON. A single Markdown code fence around it is allowed."""
    body = text.strip()
    if body.startswith("```"):
        body = re.sub(r"^```[A-Za-z0-9_-]*\s*\n?", "", body)
        body = re.sub(r"\n?```\s*$", "", body)
    return json.loads(body)


def _is_fixed(schema: Any, value: str) -> bool:
    """True if the schema fixes `value` with an enumeration or a constant."""
    if not isinstance(schema, dict):
        return False
    if value in schema.get("enum", ()) or ("const" in schema and schema["const"] == value):
        return True
    return any(
        _is_fixed(branch, value)
        for key in ("anyOf", "oneOf", "allOf")
        for branch in schema.get(key, ())
    )


def clip_with_marker(text: str, max_chars: int) -> str:
    """`text` cut to at most `max_chars` characters; a cut text ends with `…` so it never looks complete."""
    from gulyabani.quotes import clip_head

    return clip_head(text, max_chars)


def cap_strings(value: Any, schema: Any, max_chars: int) -> Any:
    """Cut every string that the schema does not fix with an enumeration (Req 11.6).

    Works on strings inside arrays and nested objects. Property names are not changed. A cut string
    ends with `…` and stays within `max_chars`.
    """
    node = schema if isinstance(schema, dict) else {}
    if isinstance(value, str):
        return value if _is_fixed(node, value) else clip_with_marker(value, max_chars)
    if isinstance(value, list):
        items = node.get("items")
        return [cap_strings(v, items if isinstance(items, dict) else {}, max_chars) for v in value]
    if isinstance(value, dict):
        props = node.get("properties", {})
        extra = node.get("additionalProperties")
        fallback = extra if isinstance(extra, dict) else {}
        return {k: cap_strings(v, props.get(k, fallback), max_chars) for k, v in value.items()}
    return value


def _run_with_timeout(provider: Provider, request: ProviderRequest) -> str:
    """Run one provider call and give up after `request.timeout_s` seconds (Req 11.4)."""
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="gulyabani-ai")
    future = executor.submit(provider, request)
    try:
        return future.result(timeout=request.timeout_s)
    except TimeoutError:
        future.cancel()
        raise AIAdapterTimeoutError(
            f"The AI did not answer within {request.timeout_s} seconds."
        ) from None
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


class AIAdapter:
    """Call the configured model and return a schema-valid, length-capped dict."""

    def __init__(self, settings: Settings, providers: dict[str, ProviderFactory] | None = None) -> None:
        self.settings = settings
        self.providers = DEFAULT_PROVIDERS if providers is None else providers

    def _provider(self) -> Provider:
        name = self.settings.llm_provider.strip().lower()
        if not name:
            raise AIAdapterConfigError("LLM_PROVIDER is not set.")
        if not self.settings.llm_model.strip():
            raise AIAdapterConfigError("LLM_MODEL is not set.")
        factory = self.providers.get(name)
        if factory is None:
            raise AIAdapterConfigError(
                f"LLM_PROVIDER '{name}' is not supported. Use one of: {', '.join(sorted(self.providers))}."
            )
        return factory(self.settings)

    def call(self, system_prompt: str, user_prompt: str, schema: dict[str, Any], max_tokens: int) -> dict[str, Any]:
        """Ask the model and return a dict that matches `schema`.

        Raises AIAdapterTimeoutError on a timeout, AIAdapterSchemaError when no attempt gave
        a valid reply, AIAdapterProviderError for provider failures, and AIAdapterConfigError
        for missing settings. No partial data is ever returned.
        """
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or not (
            MIN_MAX_TOKENS <= max_tokens <= MAX_MAX_TOKENS
        ):
            raise ValueError(f"max_tokens must be a whole number from {MIN_MAX_TOKENS} to {MAX_MAX_TOKENS}.")
        jsonschema.Draft202012Validator.check_schema(schema)
        provider = self._provider()
        request = ProviderRequest(
            model=self.settings.llm_model.strip(),
            system_prompt=system_prompt + "\n\n" + JSON_SCHEMA_INSTRUCTION.format(schema=json.dumps(schema)),
            user_prompt=user_prompt,
            max_tokens=max_tokens,
            timeout_s=self.settings.llm_timeout_s,
        )
        attempts = self.settings.llm_max_retries + 1
        problem = "no attempt was made"
        for attempt in range(1, attempts + 1):
            log.debug("AI call, attempt %d of %d", attempt, attempts)
            raw = self._ask(provider, request)
            try:
                data = parse_json_object(raw)
                if not isinstance(data, dict):
                    raise ValueError("the reply is not a JSON object")
                jsonschema.validate(data, schema)
            except (ValueError, jsonschema.ValidationError) as exc:
                problem = type(exc).__name__
                log.warning("AI reply rejected on attempt %d of %d (%s).", attempt, attempts, problem)
                continue
            return cap_strings(data, schema, self.settings.ai_response_max_chars)  # type: ignore[no-any-return]
        raise AIAdapterSchemaError(
            f"The AI gave no reply that matches the required format after {attempts} attempts ({problem})."
        )

    def _ask(self, provider: Provider, request: ProviderRequest) -> str:
        try:
            return _run_with_timeout(provider, request)
        except AIAdapterError:
            raise
        except Exception as exc:  # any provider failure; the key must not leak
            message = redact_secrets(f"{type(exc).__name__}: {exc}", self.settings)
            raise AIAdapterProviderError(f"The AI provider failed ({message[:200]}).") from None


# --- the untrusted-data boundary (Req 22) ----------------------------------------------------------


def new_nonce() -> str:
    """A fresh nonce for one agent call: 128 random bits as 32 lowercase hex characters."""
    return secrets.token_hex(NONCE_BYTES)


@cache
def _format_class() -> str:
    """A regex character class holding every Unicode format (category Cf) character."""
    ranges: list[list[int]] = []
    for code in range(sys.maxunicode + 1):
        if unicodedata.category(chr(code)) == "Cf":
            if ranges and ranges[-1][1] == code - 1:
                ranges[-1][1] = code
            else:
                ranges.append([code, code])
    return "".join(rf"\U{a:08x}-\U{b:08x}" if a != b else rf"\U{a:08x}" for a, b in ranges)


@cache
def lookalike_pattern() -> re.Pattern[str]:
    """BEGIN or END, then UNTRUSTED, EXTENSION, DATA, separated by whitespace or format characters."""
    sep = rf"(?:\s|[{_format_class()}])+"
    return re.compile(rf"(?:BEGIN|END){sep}UNTRUSTED{sep}EXTENSION{sep}DATA", re.IGNORECASE)


def __getattr__(name: str) -> Any:  # `LOOKALIKE` is built on first use, not at import
    if name == "LOOKALIKE":
        return lookalike_pattern()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def neutralise(text: str) -> str:
    """Replace every marker look-alike with a fixed text, repeating until nothing changes."""
    pattern = lookalike_pattern()
    while True:
        changed = pattern.sub(MARKER_REPLACEMENT, text)
        if changed == text:
            return text
        text = changed


def begin_marker(nonce: str) -> str:
    return f"--- BEGIN UNTRUSTED EXTENSION DATA {nonce} ---"


def end_marker(nonce: str) -> str:
    return f"--- END UNTRUSTED EXTENSION DATA {nonce} ---"


def wrap_untrusted(text: str, nonce: str) -> str:
    """The text between the two markers, then the notice line outside and after them (Req 22.2, 22.4)."""
    return f"{begin_marker(nonce)}\n{text}\n{end_marker(nonce)}\n{UNTRUSTED_DATA_NOTICE}"


def count_markers(prompt: str) -> list[str]:
    """The `BEGIN`/`END` words of every marker look-alike in `prompt`, in order."""
    return [re.match(r"[A-Za-z]+", m.group()).group().upper() for m in lookalike_pattern().finditer(prompt)]  # type: ignore[union-attr]


def section_header(label: str, nonce: str) -> str:
    """The header line of one labelled part, for example `BUNDLE [section <nonce>]:` (audit A11).

    The header carries the call's nonce, which is made after the extension text is read, so text in
    the extension cannot write a header that looks like a real one. The extension text itself is not
    changed, so verbatim quotes from it still match the excerpts.
    """
    return f"{label} [section {nonce}]:"


def build_untrusted_prompt(nonce: str, parts: list[tuple[str, str]], instruction: str) -> str:
    """The user prompt for one agent call (Req 22).

    Each labelled part gets a header that holds the nonce (`section_header`), so a forged header in
    the extension text never matches a real one.
    Each labelled part is neutralised and placed between one BEGIN and one END marker. The
    notice line and then `instruction` follow the END marker. Raises BoundaryError, before
    any model call, if the result does not hold exactly one BEGIN and one END marker, at the
    right places, with this nonce.
    """
    if len(nonce) < MIN_NONCE_HEX_CHARS or not re.fullmatch(r"[0-9a-fA-F]+", nonce):
        raise BoundaryError("The nonce must be at least 24 hexadecimal characters.")
    pieces = [f"{section_header(label, nonce)}\n{neutralise(text)}" if label else neutralise(text) for label, text in parts]
    body = neutralise("\n".join(pieces))
    prompt = wrap_untrusted(body, nonce) + "\n" + instruction
    _verify_markers(prompt, nonce, body)
    return prompt


def _verify_markers(prompt: str, nonce: str, body: str) -> None:
    found = list(lookalike_pattern().finditer(prompt))
    words = count_markers(prompt)
    begin_at = len(begin_marker(nonce).split("BEGIN")[0])  # position of "BEGIN" inside the marker line
    end_line = len(begin_marker(nonce)) + 1 + len(body) + 1
    end_at = end_line + len(end_marker(nonce).split("END")[0])
    if (
        words != ["BEGIN", "END"]
        or found[0].start() != begin_at
        or found[1].start() != end_at
        or not prompt.startswith(begin_marker(nonce))
        or prompt[end_line : end_line + len(end_marker(nonce))] != end_marker(nonce)
    ):
        raise BoundaryError("The prompt does not hold exactly one BEGIN and one END data marker.")
