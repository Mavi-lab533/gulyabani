"""Known-good extension set (Group A of the measurement plan).

Downloads the latest version of a short, fixed list of widely used extensions from Open VSX into
`samples/extensions-good/`, records what it saved, and freezes the saved set into a manifest for the
measurement harness. Like `live_window.py` and `contract_samples.py`, it is a separate tool on purpose:
the harness itself never downloads anything (see docs/measurement-protocol.md).

Run from the repository root:

    uv run python scripts/known_good_extensions.py fetch     # download once, record everything
    uv run python scripts/known_good_extensions.py freeze    # write measurements/known-good-extensions-manifest.json

The independent set (fixed after the ruleset-9 change, never looked at while writing rules) uses `--set heldout`.

Rules it keeps:
- The list is fixed in this file before any sample is scanned. Nothing is added or swapped after a result.
- Every archive goes through the same checks as the live window: public addresses only, a size limit, and the
  SHA-256 hash Open VSX publishes must match. A `.vsix` is saved as bytes and never opened or run.
- An extension that cannot be saved (not on Open VSX, too large, hash mismatch, download error) is recorded with
  its reason and listed under "excluded" in the manifest. It is not replaced by another extension.
- `fetch` runs once: a second run is refused, so the set cannot drift. `freeze` refuses to overwrite a manifest
  and refuses if a saved file no longer matches its recorded SHA-256.
- All samples are labelled `known_good`. The extensions were picked as widely used, well-known projects. That is a
  claim about how they were chosen, not a proof that they are harmless. A flagged sample is read by a person.
- `samples/` is in `.gitignore`: real archives are never committed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for _path in (str(ROOT), str(ROOT / "scripts")):
    if _path not in sys.path:  # allow `python scripts/known_good_extensions.py` from the repository root
        sys.path.insert(0, _path)

import live_window  # noqa: E402  (reuses the checked download and the log helpers)
from gulyabani.config import Settings  # noqa: E402
from gulyabani.ingester import ExtensionMeta, IngestError, SafeHttp, fetch_extension_meta  # noqa: E402

DEFAULT_DIR = ROOT / "samples" / "extensions-good"
DEFAULT_MANIFEST = ROOT / "measurements" / "known-good-extensions-manifest.json"
LOG_NAME = "known-good-fetch.jsonl"
MANIFEST_FORMAT = 1

# Fixed before any sample was scanned. Do not edit after the first measurement run.
# redhat.vscode-yaml is left out on purpose: it was used while developing the rules.
KNOWN_GOOD_EXTENSIONS: tuple[str, ...] = (
    "ms-python.python",
    "golang.Go",
    "rust-lang.rust-analyzer",
    "esbenp.prettier-vscode",
    "dbaeumer.vscode-eslint",
    "eamodio.gitlens",
    "PKief.material-icon-theme",
    "Vue.volar",
    "llvm-vs-code-extensions.vscode-clangd",
    "Dart-Code.dart-code",
)

# The held-out set. Fixed on 2026-11-29 BEFORE any of these archives was downloaded or read, after the ruleset-9
# change (docs/ruleset-9-changes.md). It is the independent check: no rule was written while looking at these.
# Chosen by one rule, written down before looking: popular, long-lived extensions in areas the first ten do not
# cover (config files, web styling, documents, infrastructure, editing helpers). If one is not on Open VSX it is
# recorded as excluded and is not replaced.
HELD_OUT_EXTENSIONS: tuple[str, ...] = (
    "bradlc.vscode-tailwindcss",
    "DavidAnson.vscode-markdownlint",
    "streetsidesoftware.code-spell-checker",
    "tamasfe.even-better-toml",
    "hashicorp.terraform",
    "usernamehw.errorlens",
    "vscodevim.vim",
    "yzhang.markdown-all-in-one",
    "Gruntfuggly.todo-tree",
    "redhat.java",
)
HELD_OUT_DIR = ROOT / "samples" / "extensions-heldout"
HELD_OUT_MANIFEST = ROOT / "measurements" / "known-good-heldout-manifest.json"


class SetError(Exception):
    """The tool cannot continue. The message is plain English."""


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def read_log(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            records.append(json.loads(raw))
        except ValueError:
            raise SetError(f"{path.name} line {number} is not valid JSON; the log is not changed") from None
    return records


def _append(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


def _real_resolve(http: SafeHttp, settings: Settings) -> Callable[[str, str], ExtensionMeta]:
    def resolve(namespace: str, name: str) -> ExtensionMeta:
        return fetch_extension_meta(namespace, name, http, settings)

    return resolve


def _real_save(http: SafeHttp, settings: Settings, folder: Path) -> Callable[[ExtensionMeta, datetime], dict[str, Any]]:
    def save(meta: ExtensionMeta, now: datetime) -> dict[str, Any]:
        return live_window.save_one(meta, http, settings, folder, now)

    return save


def fetch_all(
    folder: Path,
    resolve: Callable[[str, str], ExtensionMeta],
    save: Callable[[ExtensionMeta, datetime], dict[str, Any]],
    extensions: tuple[str, ...] = KNOWN_GOOD_EXTENSIONS,
    clock: Callable[[], datetime] = utc_now,
) -> tuple[int, int]:
    """Download the fixed list once. Returns (saved, not saved). Everything is logged."""
    log_path = folder / LOG_NAME
    if log_path.exists():
        raise SetError(f"{LOG_NAME} already exists; this set is fetched once and is never changed")
    _append(log_path, {"type": "header", "started_utc": iso(clock()), "format": 1,
                       "extensions": list(extensions),
                       "note": "Known-good extensions: latest Open VSX version, saved as bytes, never run."})
    saved = 0
    failed = 0
    for ident in extensions:
        namespace, _, name = ident.partition(".")
        try:
            meta = resolve(namespace, name)
            record = save(meta, clock())
        except IngestError as error:
            record = {"type": "skipped", "id": ident, "extension": ident, "reason": "not_found_or_error",
                      "detail": str(error)[:200], "recorded_utc": iso(clock())}
        _append(log_path, record)
        if record["type"] == "sample":
            saved += 1
        else:
            failed += 1
    return saved, failed


def freeze(folder: Path, manifest_path: Path, clock: Callable[[], datetime] = utc_now) -> tuple[int, str]:
    """Write the manifest for the saved set. Returns (sample count, SHA-256 of the manifest)."""
    if manifest_path.exists():
        raise SetError(f"{manifest_path.name} already exists; a frozen set is never changed")
    records = read_log(folder / LOG_NAME)
    if not records:
        raise SetError("nothing is fetched yet, so there is nothing to freeze")
    samples: list[dict[str, str]] = []
    excluded: list[dict[str, str]] = []
    for record in records:
        kind = record.get("type")
        if kind == "skipped":
            excluded.append({"id": f"known-good:{record.get('extension')}", "reason": str(record.get("reason"))})
        elif kind == "sample":
            path = folder / str(record["file"])
            if not path.exists():
                raise SetError(f"{record['file']} is missing; the set cannot be frozen")
            if hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
                raise SetError(f"{record['file']} no longer matches its recorded SHA-256; the set cannot be frozen")
            try:
                relative = path.resolve().relative_to(ROOT).as_posix()
            except ValueError:
                relative = path.resolve().as_posix()
            samples.append({
                "id": f"known-good:{record['id']}", "kind": "extension", "path": relative, "label": "known_good",
                "reason": (f"widely used extension, latest version at fetch time, published "
                           f"{record.get('published_utc')}, SHA-256 {record['sha256']}"),
            })
    samples.sort(key=lambda s: s["id"])
    header = next((r for r in records if r.get("type") == "header"), {})
    body = json.dumps({"format": MANIFEST_FORMAT, "frozen_utc": iso(clock()),
                       "fetched_utc": header.get("started_utc"), "excluded": excluded,
                       "samples": samples}, indent=2) + "\n"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(body, encoding="utf-8", newline="\n")
    return len(samples), hashlib.sha256(body.encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch and freeze the known-good extension set.")
    parser.add_argument("command", choices=("fetch", "freeze"))
    parser.add_argument("--set", dest="which", choices=("development", "heldout"), default="development",
                        help="development: the first ten (used to fix the rules); heldout: the independent ten")
    parser.add_argument("--dir", type=Path, default=None)
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args(argv)
    held_out = args.which == "heldout"
    args.dir = args.dir or (HELD_OUT_DIR if held_out else DEFAULT_DIR)
    args.manifest = args.manifest or (HELD_OUT_MANIFEST if held_out else DEFAULT_MANIFEST)
    extensions = HELD_OUT_EXTENSIONS if held_out else KNOWN_GOOD_EXTENSIONS
    try:
        if args.command == "freeze":
            count, digest = freeze(args.dir, args.manifest)
            print(f"Frozen: {count} samples written to {args.manifest}. Manifest SHA-256: {digest}")
            return 0
        settings = Settings(_env_file=None)
        with SafeHttp(settings) as http:
            saved, failed = fetch_all(args.dir, _real_resolve(http, settings), _real_save(http, settings, args.dir),
                                      extensions)
        print(f"Saved {saved} archives, not saved {failed} (reasons are in {LOG_NAME}).")
        return 0
    except SetError as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
