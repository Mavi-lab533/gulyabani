"""Check the text and background color pairs of the web UI against WCAG AA (4.5:1). Web UI task 8.2.

Reads the color tokens from gulyabani/web_ui/static/ui.css, computes the WCAG 2 contrast ratio of each
pair below and prints one line per pair. Exit code 1 when any pair is under 4.5:1.

Usage: uv run python scripts/check_contrast.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

CSS = Path(__file__).resolve().parent.parent / "gulyabani" / "web_ui" / "static" / "ui.css"
MINIMUM = 4.5
# (foreground token, background token): body text, captions, links and line numbers on both backgrounds.
PAIRS = [
    ("--text", "--bg"), ("--text", "--surface"),
    ("--muted", "--bg"), ("--muted", "--surface"),
    ("--accent", "--bg"), ("--accent", "--surface"),
]
_TOKEN = re.compile(r"(--[a-z-]+):\s*(#[0-9A-Fa-f]{6})\s*;")


def tokens(css_text: str) -> dict[str, str]:
    return dict(_TOKEN.findall(css_text))


def _channel(value: int) -> float:
    c = value / 255
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def luminance(hex_color: str) -> float:
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def ratio(foreground: str, background: str) -> float:
    light, dark = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def check(css_text: str) -> list[tuple[str, str, float]]:
    """(foreground, background, ratio) for every pair."""
    table = tokens(css_text)
    return [(fg, bg, ratio(table[fg], table[bg])) for fg, bg in PAIRS]


def main() -> int:
    results = check(CSS.read_text(encoding="utf-8"))
    for fg, bg, value in results:
        status = "ok" if value >= MINIMUM else "UNDER 4.5:1"
        print(f"{fg} on {bg}: {value:.2f}:1 {status}")
    return 0 if all(value >= MINIMUM for _, _, value in results) else 1


if __name__ == "__main__":
    sys.exit(main())
