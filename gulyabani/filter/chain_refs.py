"""Chain references in an extension (task 25a.5): EVM addresses and wallet words. Offline, informational.

Two outputs:

- `find_chain_references`: every hard-coded EVM address (`0x` and 40 hex digits) and every wallet-related
  word (private key, seed phrase, mnemonic, keystore, eth_sendTransaction, approve(, setApprovalForAll) in
  the text files, with file, physical line, column and a verbatim quote. They are shown on the card under
  "Chain references (informational)". They are never findings and never change the verdict.
- `wallet_secret_signals`: the ONE case that does raise a Stage 1 signal. A file that names wallet
  secrets (private key, seed phrase, mnemonic, keystore) AND has a `raw_ip` or `tunnel_service` signal
  from the existing rules gets one high `wallet_secret_with_outbound` signal. The generic words (private key,
  keystore, mnemonic) count only when the file also shows a wallet context (see WALLET_CONTEXT); "seed phrase" counts alone. A bare address, a bare
  wallet word, or `approve(` alone never raises anything.

Gulyabani never looks an address up on any chain and never contacts a node or an explorer.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The wallet-theft combination is narrow on purpose and not exhaustive: secrets sent to an ordinary web
  address, split over files, or built at run time are not caught by it.
- Only EVM addresses written out in full are listed (upper or lower case). Addresses of other chains,
  ENS names and addresses built at run time are not.
- Binary files and files that could not be read are not searched.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from gulyabani.models import ArchiveContents, ChainReference, Signal
from gulyabani.quotes import DEFAULT_QUOTE_CHARS, clip_from, clip_window
from gulyabani.text_view import to_physical

MAX_CHAIN_REFERENCES = 25  # listed on the card; the true total is reported in a note
EVIDENCE_MAX_CHARS = 200
OUTBOUND_TYPES = frozenset({"raw_ip", "tunnel_service"})
WALLET_THEFT_TYPE = "wallet_secret_with_outbound"

EVM_ADDRESS = re.compile(r"(?<![0-9A-Za-z_$])0x[0-9a-fA-F]{40}(?![0-9A-Za-z_$])")
# Whole-word match (the pattern is IGNORECASE, so the guards that look at letter case are scoped with `(?-i:...)`):
# - Left guard: not inside a word (no letter or digit before), or the marker starts with an uppercase letter
#   (a camelCase word start such as `walletPrivateKey` or `readMnemonic`).
# - Right guard: not followed by a lowercase letter or digit that continues the word, so `TSPrivateKeyword`,
#   `PrivateKeyword`, `mnemonics` and `keystores` do not match, while `PrivateKey_value` and `privateKeyFile` do.
SECRET_WORDS = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?-i:(?=[A-Z])))"
    r"(?:private[\s_-]?key|seed[\s_-]?phrase|mnemonic|keystore)"
    r"(?-i:(?![a-z0-9]))",
    re.IGNORECASE,
)
OTHER_WALLET_WORDS = re.compile(r"eth_sendTransaction|setApprovalForAll|\bapprove\s*\(", re.IGNORECASE)
# "private key", "keystore" and "mnemonic" alone are ordinary words: TLS, SSH and JWT code, certificate viewers,
# secret scanners, the Azure MSAL `clearKeystore()` method, the Java `.keystore` file extension, a "mnemonic" comment.
# Added after the live-window review (2026-11-30): these words raised the wallet finding in 29 of the 47 archives
# with a high finding on that set, and every one that was read by hand was harmless. They now count only when the
# same file also shows a wallet context: an EVM address, a wallet call, or a wallet word. "seed phrase" still counts
# on its own.
GENERIC_SECRET_WORD = re.compile(r"private[\s_-]?key|keystore|mnemonic", re.IGNORECASE)
WALLET_CONTEXT = re.compile(
    r"eth_sendTransaction|setApprovalForAll|wallet|\b(?:metamask|web3|ethers|bip-?39|bip-?32|hdkey|solana|phantom)\b"
    r"|(?<![0-9A-Za-z_$])0x[0-9a-fA-F]{40}(?![0-9A-Za-z_$])",
    re.IGNORECASE,
)


def _place(archive: ArchiveContents, path: str, number: int, start: int) -> tuple[int, int]:
    """(physical line, 1-based column) of offset `start` in view line `number`."""
    view = archive.view(path)
    if view.virtual:
        return to_physical(view, number, start + 1)
    return view.lines[number - 1].physical_line, start + 1


def find_chain_references(archive: ArchiveContents) -> tuple[list[ChainReference], int]:
    """(the first MAX_CHAIN_REFERENCES references in path and line order, the total number found)."""
    found: list[ChainReference] = []
    total = 0
    for path in sorted(archive.entries):
        if not archive.entries[path].is_text:
            continue
        for line in archive.view(path).lines:
            if not line.text:
                continue
            hits = [("evm_address", m) for m in EVM_ADDRESS.finditer(line.text)]
            hits += [("wallet_keyword", m) for m in SECRET_WORDS.finditer(line.text)]
            hits += [("wallet_keyword", m) for m in OTHER_WALLET_WORDS.finditer(line.text)]
            for kind, m in sorted(hits, key=lambda h: h[1].start()):
                total += 1
                if len(found) >= MAX_CHAIN_REFERENCES:
                    continue
                physical, column = _place(archive, path, line.number, m.start())
                quote = clip_window(line.text, m.start(), m.end(), DEFAULT_QUOTE_CHARS).quote
                found.append(ChainReference(kind, path, physical, quote, m.group(), column))  # type: ignore[arg-type]
    return found, total


def more_references_note(shown: int, total: int) -> str | None:
    if total <= shown:
        return None
    return f"{total - shown} more chain reference(s) were found; only the first {shown} are listed."


def wallet_secret_signals(archive: ArchiveContents, signals: Sequence[Signal]) -> list[Signal]:
    """One high signal per file that names wallet secrets and also has a raw-IP or tunnel signal.

    A raw-IP signal that only names loopback addresses (`loopback_only`) does not count as outbound."""
    outbound: dict[str, Signal] = {}
    for s in signals:
        if s.extra.get("loopback_only"):
            continue  # 127.0.0.1 or ::1 only: the data cannot leave the machine through it
        if s.signal_type in OUTBOUND_TYPES and s.file_path and s.file_path not in outbound:
            outbound[s.file_path] = s
    result: list[Signal] = []
    for path in sorted(outbound):
        entry = archive.entries.get(path)
        if entry is None or not entry.is_text:
            continue
        view = archive.view(path)
        has_wallet_context = any(WALLET_CONTEXT.search(line.text) for line in view.lines if line.text)
        for line in view.lines:
            m = SECRET_WORDS.search(line.text)
            if m is None:
                continue
            if GENERIC_SECRET_WORD.fullmatch(m.group()) and not has_wallet_context:
                continue  # an ordinary crypto or storage word with no wallet context
            extra: dict[str, object] = {
                "keyword": m.group(), "outbound_signal": outbound[path].signal_type,
                "outbound_line": outbound[path].line_number,
            }
            if view.dense:
                physical, col = to_physical(view, line.number, m.start() + 1)
                extra.update(dense=True, physical_line=physical, col_start=col, col_end=col + len(m.group()) - 1)
            result.append(Signal(WALLET_THEFT_TYPE, "high", path, line.number,
                                 clip_from(line.text, m.start(), EVIDENCE_MAX_CHARS), extra))
            break
    return result
