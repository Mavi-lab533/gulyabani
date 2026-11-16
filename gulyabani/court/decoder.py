"""Decoder_Tool: turns hidden text back into readable text (Requirement 7.4).

Three passes over a piece of source text:
  (a) large base64 or hex blobs            -> `[DECODED BLOB]`
  (b) short base64 or hex strings with a payload -> `[DECODED STRING]`
  (c) escape sequences and char-code arrays      -> `[DECODED ESCAPE]`, `[DECODED CHARCODE]`

Decoding is text conversion only. Nothing is executed, nothing is written to disk,
and the same input always gives the same output (rule 7: code decodes, not the AI).

Known limits (also listed in docs/what-it-does-not-cover.md):
- Only base64, hex, `\\xNN`, `\\uNNNN`, `String.fromCharCode(...)` and number arrays
  are decoded. Other encodings (rot13, XOR, gzip, multi-step chains) are not.
- A payload is recognised by a URL, an IPv4 address, a dotted host name or one of a
  few shell words. A payload without any of these is not reported by passes (b) and (c).
- At most `MAX_DECODED_PER_TEXT` decoded results are kept for one piece of text.
- Names built at run time are not reconstructed.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from gulyabani.filter.fingerprint import BARE_IPV4_PATTERN

MAX_DECODED_PER_TEXT = 5
BLOB_MIN_CHARS = 64
BLOB_MIN_DISTINCT_CHARS = 8  # a run such as "=====" or "/////" is a banner, not data
SHORT_MIN_CHARS = 16

_BLOB_RUN = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % BLOB_MIN_CHARS)
_SHORT_RUN = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % SHORT_MIN_CHARS)
_HEX_ONLY = re.compile(r"^[0-9A-Fa-f]+$")

_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://\S", re.IGNORECASE)
_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
_SHELL_WORD = re.compile(r"\b(?:bash|sh|cmd|powershell|exec|eval|wget|curl)\b", re.IGNORECASE)

_STRING = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`", re.DOTALL)
_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_NUMBER_ARRAY = re.compile(r"\[\s*(\d{1,6}(?:\s*,\s*\d{1,6}){3,})\s*,?\s*\]")
_FROM_CHAR_CODE = re.compile(r"String\s*\.\s*fromCharCode\s*\(\s*(\d{1,6}(?:\s*,\s*\d{1,6})*)\s*\)")


@dataclass(frozen=True)
class Decoded:
    label: str  # for example "[DECODED BLOB]"
    text: str  # the decoded text, without the label
    position: int  # offset of the source in the scanned text

    @property
    def excerpt_text(self) -> str:
        return f"{self.label} {self.text}"


def has_payload(text: str) -> bool:
    """True if `text` holds a URL, an IPv4 address, a host name or a shell word."""
    return bool(_URL.search(text) or BARE_IPV4_PATTERN.search(text) or _HOST.search(text) or _SHELL_WORD.search(text))


def _printable(raw: bytes) -> str:
    """Bytes as text for display: invalid UTF-8 and control characters become `.`."""
    text = raw.decode("utf-8", errors="replace")
    return "".join(c if (c in "\n\t" or (c.isprintable() and c != "\ufffd")) else "." for c in text)


def _is_printable_ascii(raw: bytes) -> bool:
    return bool(raw) and all(32 <= b < 127 or b in (9, 10, 13) for b in raw)


def _decode_forms(run: str) -> list[bytes]:
    """Possible byte forms of an encoded run: hex first (if it is hex), then base64."""
    forms: list[bytes] = []
    body = run.rstrip("=")
    if _HEX_ONLY.match(body) and len(body) % 2 == 0:
        try:
            forms.append(bytes.fromhex(body))
        except ValueError:
            pass
    try:
        forms.append(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
    except (binascii.Error, ValueError):
        pass
    return forms


def decode_blobs(text: str, min_decoded_bytes: int) -> list[tuple[Decoded, tuple[int, int]]]:
    """Pass (a): runs of 64 or more characters that decode to more than `min_decoded_bytes`.

    Returns each result with the span of its source run, so pass (b) can skip it.
    """
    found: list[tuple[Decoded, tuple[int, int]]] = []
    for match in _BLOB_RUN.finditer(text):
        run = match.group()
        if len(set(run)) < BLOB_MIN_DISTINCT_CHARS:
            continue
        forms = _decode_forms(run)
        if not forms:
            continue
        raw = forms[0]
        if len(raw) > min_decoded_bytes:
            found.append((Decoded("[DECODED BLOB]", _printable(raw), match.start()), match.span()))
    return found


def decode_short_strings(text: str, skip: tuple[tuple[int, int], ...] = ()) -> list[Decoded]:
    """Pass (b): runs of 16 or more characters whose bytes are printable ASCII with a payload."""
    found: list[Decoded] = []
    for match in _SHORT_RUN.finditer(text):
        if any(a <= match.start() < b for a, b in skip):
            continue
        for raw in _decode_forms(match.group()):
            if _is_printable_ascii(raw):
                decoded = raw.decode("ascii")
                if has_payload(decoded):
                    found.append(Decoded("[DECODED STRING]", decoded, match.start()))
                    break
    return found


def _replace_escapes(literal: str) -> str:
    def one(match: re.Match[str]) -> str:
        code = int(match.group(1) or match.group(2), 16)
        return "\ufffd" if 0xD800 <= code <= 0xDFFF else chr(code)

    return _ESCAPE.sub(one, literal)


def _chars(numbers: str) -> str | None:
    values = [int(n) for n in re.split(r"\s*,\s*", numbers.strip())]
    if any(v > 0x10FFFF or 0xD800 <= v <= 0xDFFF for v in values):
        return None
    return "".join(chr(v) for v in values)


def decode_escapes(text: str) -> list[Decoded]:
    """Pass (c): `\\xNN` and `\\uNNNN` strings, number arrays and `String.fromCharCode(...)` calls."""
    found: list[Decoded] = []
    for match in _STRING.finditer(text):
        literal = next(g for g in match.groups() if g is not None)
        if "\\x" not in literal and "\\u" not in literal:
            continue
        rebuilt = _replace_escapes(literal)
        if rebuilt != literal and has_payload(rebuilt):
            found.append(Decoded("[DECODED ESCAPE]", rebuilt, match.start()))
    for pattern in (_NUMBER_ARRAY, _FROM_CHAR_CODE):
        for match in pattern.finditer(text):
            rebuilt = _chars(match.group(1))
            if rebuilt is not None and has_payload(rebuilt):
                found.append(Decoded("[DECODED CHARCODE]", rebuilt, match.start()))
    return found


def decode_all(text: str, min_blob_decoded_bytes: int) -> list[Decoded]:
    """All three passes, in source order, without duplicates (at most MAX_DECODED_PER_TEXT)."""
    blobs = decode_blobs(text, min_blob_decoded_bytes)
    results = [d for d, _ in blobs]
    results += decode_short_strings(text, tuple(span for _, span in blobs))
    results += decode_escapes(text)
    seen: set[tuple[str, str]] = set()
    unique: list[Decoded] = []
    for item in sorted(results, key=lambda d: (d.position, d.label, d.text)):
        key = (item.label, item.text)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique[:MAX_DECODED_PER_TEXT]
