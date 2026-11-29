"""Show how the model answers a small JSON question, so a failed AI step can be understood.

Prints finish reason, token counts, the length of the reply text, and the first 300 characters of the reply
(model output, never the key). Needs LLM_API_KEY, optional LLM_BASE_URL, LLM_MODEL in the environment.
Tries three token limits so we can see whether the reply is cut off by the limit.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

BASE = (os.environ.get("LLM_BASE_URL") or "https://api.meta.ai/v1").rstrip("/")
MODEL = os.environ.get("LLM_MODEL") or "muse-spark-1.3"
KEY = os.environ.get("LLM_API_KEY", "").strip()


def ask(max_tokens: int, json_mode: bool) -> None:
    body: dict = {
        "model": MODEL, "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": "You answer only with one JSON object that has the keys verdict (string) and reasons (list of strings)."},
            {"role": "user", "content": "A packaged script runs curl to download a JSON file from raw.githubusercontent.com at build time. Is that suspicious?"},
        ],
    }
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    request = urllib.request.Request(BASE + "/chat/completions", data=json.dumps(body).encode(), headers={
        "Authorization": f"Bearer {KEY}", "Content-Type": "application/json", "User-Agent": "gulyabani-probe"})
    label = f"max_tokens={max_tokens} json_mode={json_mode}"
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = json.load(response)
    except urllib.error.HTTPError as error:
        print(label, "-> HTTP", error.code)
        return
    choice = data["choices"][0]
    message = choice.get("message", {})
    text = message.get("content") or ""
    print(label, "-> finish:", choice.get("finish_reason"), "| usage:", data.get("usage"),
          "| content chars:", len(text), "| other message keys:", sorted(k for k in message if k != "content"))
    print("   start:", repr(text[:300]))


if __name__ == "__main__":
    for tokens, mode in ((1024, True), (4096, True), (4096, False)):
        ask(tokens, mode)
