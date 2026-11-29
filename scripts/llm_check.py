"""Check that the key in LLM_API_KEY reaches the model server. Prints only yes/no facts and model names.

It never prints the key, any part of it, or the server's reply text beyond a short error code word.
Run from the repository root with LLM_API_KEY (and optionally LLM_BASE_URL, LLM_MODEL) set in the environment:

    uv run python scripts/llm_check.py

Default server: the Meta Model API (https://api.meta.ai/v1, OpenAI-compatible). Output lines it prints:
    models: [...]          the model ids the key can use
    chat: ok | HTTP <code> a one-word test question to the chosen model
    json_mode: ok | rejected   whether the server accepts `response_format` (LLM_JSON_MODE=false when rejected)
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_BASE = "https://api.meta.ai/v1"
DEFAULT_MODEL = "muse-spark-1.3"


def _call(url: str, key: str, body: dict | None = None) -> tuple[int, dict | None]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "gulyabani-check"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except Exception:  # noqa: BLE001  (a diagnostic tool: any parse problem just means no body)
            return error.code, None
    except OSError as error:
        print(f"could not connect: {type(error).__name__}")
        return 0, None


def _code_word(body: dict | None) -> object:
    error = (body or {}).get("error")
    return error.get("code") if isinstance(error, dict) else None


def main() -> int:
    key = os.environ.get("LLM_API_KEY", "").strip().strip("\"'")
    base = (os.environ.get("LLM_BASE_URL") or DEFAULT_BASE).rstrip("/")
    model = os.environ.get("LLM_MODEL") or DEFAULT_MODEL
    print(f"key present: {bool(key)}; starts with LLM_: {key.startswith('LLM_')}; length: {len(key)}; has spaces: {' ' in key}")
    status, body = _call(base + "/models", key)
    if status != 200:
        print(f"HTTP {status}; error code word: {_code_word(body)}")
        return 1
    print("models:", [m.get("id") for m in (body or {}).get("data", [])])
    chat = {"model": model, "max_tokens": 20, "messages": [{"role": "user", "content": "Reply with the word ready."}]}
    status, body = _call(base + "/chat/completions", key, chat)
    print("chat:", "ok" if status == 200 else f"HTTP {status}; error code word: {_code_word(body)}")
    if status != 200:
        return 1
    chat["messages"] = [{"role": "user", "content": 'Reply with JSON: {"ready": true}'}]
    chat["response_format"] = {"type": "json_object"}
    status, _ = _call(base + "/chat/completions", key, chat)
    print("json_mode:", "ok" if status == 200 else "rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
