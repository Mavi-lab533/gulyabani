"""Live window collector (Group E of the measurement plan).

Downloads the newest extension versions from Open VSX into `samples/live/`, records what it saved, and can
freeze the saved set into a manifest for the measurement harness. It is a separate tool on purpose: the
harness itself never downloads anything (see docs/measurement-protocol.md).

Run from the repository root:

    uv run python scripts/live_window.py                 # collect (default: up to 150 new archives)
    uv run python scripts/live_window.py --dry-run       # list what would be collected, download nothing
    uv run python scripts/live_window.py --freeze        # write measurements/live-window-manifest.json
    uv run python scripts/live_window.py --index-only --index-file PATH   # list new versions only (no download)
    uv run python scripts/live_window.py --from-index PATH               # download what an index lists

Rules it keeps:
- It never opens, unpacks or runs an archive. A `.vsix` is saved as bytes and its SHA-256 is compared with the
  hash Open VSX publishes (the same check `gulyabani scan` makes). A mismatch is recorded and the file is not kept.
- It uses the ingester's HTTP client: public addresses only, redirects checked by hand, a timeout, a size limit.
  An archive is downloaded only from the same host as the Open VSX API.
- Every extension that is found but not saved is recorded with a reason (too large, no archive, hash mismatch,
  unsafe name, download error). Nothing is dropped silently.
- `samples/` is in `.gitignore`: real archives are never committed.
- The log is append-only: `samples/live/live-window.jsonl`. The first line is the window header with the start time.
- Freezing refuses to overwrite an existing manifest, and refuses if a saved file no longer matches its SHA-256.
  After the freeze, the set is not changed: measure it once, then read the flagged ones by hand.
- Freezing keeps at most `--max-per-namespace` (default 5) archives per publisher namespace, the ones published
  first. The rest are listed in the manifest under "excluded" with the reason, so the cut is visible. This rule was
  fixed before any sample was scanned, after the first collection showed one publisher with 59 of 150 archives.

The index (for a machine that is often off): `--index-only` appends one record per new version (name, version,
publication time, download and hash addresses) to an index file and downloads nothing. A scheduled GitHub job
runs it every hour and keeps the file on the `live-window-index` branch. `--from-index` later downloads, with
the same checks as above, every listed version that the local log does not have yet. Old versions stay on
Open VSX, so nothing is lost while the computer is off. The index is treated as untrusted data: names are
checked again and downloads must come from the Open VSX host.

How the window works: the first run saves up to `--limit` of the newest versions (the backfill). Later runs page
through the newest-first search results until they reach a version that was already seen, and save what is new.
Search results are ordered by publication time of each extension's latest version.

Known limits (also in docs/measurement-protocol.md):
- Only the latest version of an extension is saved at the time it is seen. If an extension publishes twice
  between two runs, the first of the two is missed.
- The window starts when the tool is first run, not at a calendar boundary. Versions published before that
  (the backfill) are included and marked with their real publication time.
- Samples are `unlabelled`: nothing says they are good or bad. The measurement counts how many were flagged, and a
  person reads the flagged ones. It does not give a false-alarm rate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow `python scripts/live_window.py` from the repository root
    sys.path.insert(0, str(ROOT))

from gulyabani.config import Settings  # noqa: E402
from gulyabani.ingester import (  # noqa: E402
    ArchiveTooLargeError,
    ChecksumMismatchError,
    ExtensionMeta,
    IngestError,
    SafeHttp,
    download_archive,
    fetch_sha256,
    parse_extension_meta,
    verify_archive,
)

DEFAULT_DIR = ROOT / "samples" / "live"
DEFAULT_MANIFEST = ROOT / "measurements" / "live-window-manifest.json"
LOG_NAME = "live-window.jsonl"
INDEX_NAME = "live-window-index.jsonl"
DEFAULT_INDEX_LIMIT = 500
DEFAULT_INDEX_PAGES = 10
DEFAULT_LIMIT = 150
DEFAULT_PAGE_SIZE = 100
DEFAULT_MAX_PAGES = 20
DEFAULT_DELAY_S = 0.3
DEFAULT_MAX_PER_NAMESPACE = 5  # decided before any sample was scanned: one publisher must not dominate the set
MANIFEST_FORMAT = 1
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]*\Z")


class WindowError(Exception):
    """The tool cannot continue. The message is plain English."""


@dataclass
class WindowLog:
    """What the log file says so far."""

    window_start_utc: str | None
    seen: set[str]  # ids recorded as saved or skipped
    saved: list[dict[str, Any]]
    skipped: list[dict[str, Any]]
    newest_published_utc: str | None  # of everything recorded
    retry_oldest_utc: str | None = None  # oldest version whose download failed and is tried again


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def version_id(namespace: str, name: str, version: str) -> str:
    return f"{namespace}.{name}@{version}"


def safe_file_name(namespace: str, name: str, version: str) -> str | None:
    """`namespace.name-version.vsix`, or None when a part could put an unsafe name on disk."""
    if not (_NAME.match(namespace) and _NAME.match(name) and _VERSION.match(version)):
        return None
    if ".." in namespace + name + version:
        return None
    return f"{namespace}.{name}-{version}.vsix"


# --- the log ----------------------------------------------------------------------------------------------------


def read_log(path: Path) -> WindowLog:
    log = WindowLog(None, set(), [], [], None)
    if not path.exists():
        return log
    retry: dict[str, str] = {}  # id -> published time, for downloads that failed
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except ValueError:
            raise WindowError(f"{path.name} line {number} is not valid JSON; the log is not changed") from None
        kind = record.get("type")
        if kind == "header":
            log.window_start_utc = record.get("window_start_utc")
        elif kind in ("sample", "skipped"):
            published = record.get("published_utc")
            if kind == "skipped" and record.get("reason") == "download_error":
                # A download error may be temporary: it is tried again, so paging must reach it.
                if isinstance(published, str):
                    retry[str(record.get("id"))] = published
            else:
                log.seen.add(str(record.get("id")))
            (log.saved if kind == "sample" else log.skipped).append(record)
            if isinstance(published, str) and (log.newest_published_utc is None or published > log.newest_published_utc):
                log.newest_published_utc = published
    pending = [published for ident, published in retry.items() if ident not in log.seen]
    log.retry_oldest_utc = min(pending) if pending else None
    return log


def append_record(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


# --- Open VSX ---------------------------------------------------------------------------------------------------


def search_page(http: SafeHttp, settings: Settings, offset: int, size: int) -> tuple[list[ExtensionMeta], int]:
    """(parsed entries, number of malformed entries) of one newest-first search page."""
    url = (
        f"{settings.openvsx_api_url.rstrip('/')}/-/search?sortBy=timestamp&sortOrder=desc"
        f"&size={size}&offset={offset}&includeAllVersions=false"
    )
    try:
        data = json.loads(http.get(url).body)
    except (ValueError, UnicodeDecodeError):
        raise WindowError("Open VSX returned a search page that is not valid JSON") from None
    entries = data.get("extensions") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise WindowError("Open VSX returned a search page without an \"extensions\" list")
    parsed: list[ExtensionMeta] = []
    bad = 0
    for entry in entries:
        try:
            parsed.append(parse_extension_meta(entry))
        except IngestError:
            bad += 1
    return parsed, bad


def _same_host(url: str, api_url: str) -> bool:
    return (urlsplit(url).hostname or "") == (urlsplit(api_url).hostname or "x")


def save_one(
    meta: ExtensionMeta, http: SafeHttp, settings: Settings, folder: Path, now: datetime
) -> dict[str, Any]:
    """Download and check one archive. Returns the log record: a `sample`, or a `skipped` with a reason."""
    ident = version_id(meta.namespace, meta.name, meta.version)
    base = {"id": ident, "extension": f"{meta.namespace}.{meta.name}", "version": meta.version,
            "published_utc": meta.timestamp}

    def skipped(reason: str) -> dict[str, Any]:
        return {**base, "type": "skipped", "reason": reason, "recorded_utc": iso(now)}

    file_name = safe_file_name(meta.namespace, meta.name, meta.version)
    if file_name is None:
        return skipped("unsafe_name")
    if not meta.download_url or not meta.sha256_url:
        return skipped("no_archive")
    if not _same_host(meta.download_url, settings.openvsx_api_url):
        return skipped("download_host_differs_from_api_host")
    try:
        expected = fetch_sha256(meta.sha256_url, http)
        raw = download_archive(meta.download_url, settings.max_archive_size_mb * 1024 * 1024, http)
        verify_archive(raw, expected)
    except ArchiveTooLargeError:
        return skipped("too_large")
    except ChecksumMismatchError:
        return skipped("hash_mismatch")
    except IngestError:
        return skipped("download_error")
    target = folder / file_name
    partial = folder / (file_name + ".part")
    folder.mkdir(parents=True, exist_ok=True)
    partial.write_bytes(raw)
    partial.replace(target)
    return {**base, "type": "sample", "file": file_name, "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw), "downloaded_utc": iso(now)}


# --- collecting -------------------------------------------------------------------------------------------------


@dataclass
class CollectResult:
    saved: int = 0
    skipped: int = 0
    already_seen: int = 0
    malformed: int = 0
    pages: int = 0
    stopped_because: str = ""


def collect(
    folder: Path, settings: Settings, http: SafeHttp, *, limit: int, page_size: int, max_pages: int,
    dry_run: bool, delay_s: float, clock: Callable[[], datetime] = utc_now,
    sleep: Callable[[float], None] = time.sleep,
) -> CollectResult:
    log_path = folder / LOG_NAME
    log = read_log(log_path)
    result = CollectResult()
    if log.window_start_utc is None and not dry_run:
        append_record(log_path, {"type": "header", "window_start_utc": iso(clock()), "format": 1,
                                 "note": "Live window: newest Open VSX versions, saved as bytes, never run."})
    since = log.newest_published_utc
    if since is not None and log.retry_oldest_utc is not None:
        since = min(since, log.retry_oldest_utc)
    seen = set(log.seen)
    for page in range(max_pages):
        entries, bad = search_page(http, settings, page * page_size, page_size)
        result.pages += 1
        result.malformed += bad
        if not entries:
            result.stopped_because = "no more search results"
            return result
        for meta in entries:
            ident = version_id(meta.namespace, meta.name, meta.version)
            if ident in seen:
                result.already_seen += 1
                if since is not None and meta.timestamp is not None and meta.timestamp <= since:
                    result.stopped_because = "reached versions that were already collected"
                    return result
                continue
            if result.saved >= limit:
                result.stopped_because = f"reached the limit of {limit} new archives"
                return result
            if dry_run:
                result.saved += 1
                continue
            record = save_one(meta, http, settings, folder, clock())
            append_record(log_path, record)
            seen.add(ident)
            if record["type"] == "sample":
                result.saved += 1
                sleep(delay_s)
            else:
                result.skipped += 1
    result.stopped_because = f"reached the limit of {max_pages} pages"
    return result


# --- the index (list now, download later) ----------------------------------------------------------------------


def read_index(path: Path) -> tuple[dict[str, dict[str, Any]], str | None]:
    """(records by id, newest publication time) of an index file. A missing file is an empty index."""
    records: dict[str, dict[str, Any]] = {}
    newest: str | None = None
    if not path.exists():
        return records, newest
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except ValueError:
            raise WindowError(f"{path.name} line {number} is not valid JSON; the index is not changed") from None
        ident = record.get("id") if isinstance(record, dict) else None
        if not isinstance(ident, str):
            continue  # the header line has no id
        records.setdefault(ident, record)
        published = record.get("published_utc")
        if isinstance(published, str) and (newest is None or published > newest):
            newest = published
    return records, newest


def index_new(
    index_path: Path, settings: Settings, http: SafeHttp, *, limit: int, page_size: int, max_pages: int,
    clock: Callable[[], datetime] = utc_now,
) -> CollectResult:
    """Append the versions that are not in the index yet. Downloads nothing. `saved` counts the new records."""
    records, since = read_index(index_path)
    if not index_path.exists() or not index_path.read_text(encoding="utf-8").strip():
        append_record(index_path, {"type": "index_header", "started_utc": iso(clock()), "format": 1})
    result = CollectResult()
    for page in range(max_pages):
        entries, bad = search_page(http, settings, page * page_size, page_size)
        result.pages += 1
        result.malformed += bad
        if not entries:
            result.stopped_because = "no more search results"
            return result
        for meta in entries:
            ident = version_id(meta.namespace, meta.name, meta.version)
            if ident in records:
                result.already_seen += 1
                if since is not None and meta.timestamp is not None and meta.timestamp <= since:
                    result.stopped_because = "reached versions that are already in the index"
                    return result
                continue
            if result.saved >= limit:
                result.stopped_because = f"reached the limit of {limit} new index records"
                return result
            record = {"id": ident, "namespace": meta.namespace, "name": meta.name, "version": meta.version,
                      "published_utc": meta.timestamp, "download_url": meta.download_url,
                      "sha256_url": meta.sha256_url, "first_seen_utc": iso(clock())}
            append_record(index_path, record)
            records[ident] = record
            result.saved += 1
    result.stopped_because = f"reached the limit of {max_pages} pages"
    return result


def _meta_from_index(record: dict[str, Any]) -> ExtensionMeta | None:
    """The fields a download needs, or None when the record is not a well-formed index record."""
    fields = ("namespace", "name", "version", "download_url", "sha256_url")
    if not all(isinstance(record.get(f), str) and record[f] for f in fields):
        return None
    published = record.get("published_utc")
    return ExtensionMeta(
        namespace=record["namespace"], name=record["name"], version=record["version"], display_name="",
        description="", verified=False, published_by=None, published_with_trusted_publishing=False,
        timestamp=published if isinstance(published, str) else None, repository=None,
        download_url=record["download_url"], sha256_url=record["sha256_url"], all_versions={},
    )


def fetch_from_index(
    index_path: Path, folder: Path, settings: Settings, http: SafeHttp, *, limit: int, delay_s: float,
    clock: Callable[[], datetime] = utc_now, sleep: Callable[[float], None] = time.sleep,
) -> CollectResult:
    """Download every indexed version that the local log does not have, newest first."""
    records, _ = read_index(index_path)
    if not records:
        raise WindowError(f"{index_path.name} is missing or has no versions in it")
    log_path = folder / LOG_NAME
    log = read_log(log_path)
    if log.window_start_utc is None:
        append_record(log_path, {"type": "header", "window_start_utc": iso(clock()), "format": 1,
                                 "note": "Live window: newest Open VSX versions, saved as bytes, never run."})
    result = CollectResult()
    pending = [r for ident, r in records.items() if ident not in log.seen]
    pending.sort(key=lambda r: (str(r.get("published_utc")), str(r.get("id"))), reverse=True)
    result.already_seen = len(records) - len(pending)
    for record in pending:
        if result.saved >= limit:
            result.stopped_because = f"reached the limit of {limit} new archives"
            return result
        meta = _meta_from_index(record)
        if meta is None:
            result.malformed += 1
            continue
        saved = save_one(meta, http, settings, folder, clock())
        append_record(log_path, saved)
        if saved["type"] == "sample":
            result.saved += 1
            sleep(delay_s)
        else:
            result.skipped += 1
    result.stopped_because = "everything in the index was handled"
    return result


# --- freezing ---------------------------------------------------------------------------------------------------


def freeze(
    folder: Path, manifest_path: Path, clock: Callable[[], datetime] = utc_now,
    max_per_namespace: int = DEFAULT_MAX_PER_NAMESPACE,
) -> tuple[int, str]:
    """Write the manifest for the saved set. Returns (sample count, SHA-256 of the manifest).

    At most `max_per_namespace` archives per namespace are kept, the earliest published (ties by id).
    The others are written under "excluded", never dropped silently."""
    if manifest_path.exists():
        raise WindowError(f"{manifest_path.name} already exists; a frozen set is never changed")
    log = read_log(folder / LOG_NAME)
    if not log.saved:
        raise WindowError("nothing is saved yet, so there is nothing to freeze")
    samples: list[dict[str, str]] = []
    excluded: list[dict[str, str]] = []
    taken: dict[str, int] = {}
    ordered = sorted(log.saved, key=lambda r: (str(r.get("published_utc")), str(r["id"])))
    kept = []
    for record in ordered:
        namespace = str(record["extension"]).split(".", 1)[0].casefold()
        if taken.get(namespace, 0) >= max_per_namespace:
            excluded.append({"id": f"live:{record['id']}", "reason": f"namespace cap of {max_per_namespace}"})
            continue
        taken[namespace] = taken.get(namespace, 0) + 1
        kept.append(record)
    for record in sorted(kept, key=lambda r: str(r["id"])):
        path = folder / str(record["file"])
        if not path.exists():
            raise WindowError(f"{record['file']} is missing; the set cannot be frozen")
        if hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
            raise WindowError(f"{record['file']} no longer matches its recorded SHA-256; the set cannot be frozen")
        try:
            relative = path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            relative = path.resolve().as_posix()
        samples.append({
            "id": f"live:{record['id']}", "kind": "extension", "path": relative, "label": "unlabelled",
            "reason": (f"live window: latest version published {record['published_utc']}, "
                       f"saved {record['downloaded_utc']}, SHA-256 {record['sha256']}"),
        })
    body = json.dumps({"format": MANIFEST_FORMAT, "frozen_utc": iso(clock()),
                       "window_start_utc": log.window_start_utc, "max_per_namespace": max_per_namespace,
                       "excluded": excluded, "samples": samples}, indent=2) + "\n"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(body, encoding="utf-8", newline="\n")
    return len(samples), hashlib.sha256(body.encode("utf-8")).hexdigest()


# --- command line -----------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect the newest Open VSX extension archives for the live window.")
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="folder for archives and the log")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="manifest written by --freeze")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="most new archives to save in one run")
    parser.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE)
    parser.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES)
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY_S, help="seconds to wait between downloads")
    parser.add_argument("--max-per-namespace", type=int, default=DEFAULT_MAX_PER_NAMESPACE,
                        help="with --freeze: most archives kept per publisher namespace")
    parser.add_argument("--index-only", action="store_true", help="append new versions to --index-file; download nothing")
    parser.add_argument("--index-file", type=Path, default=None, help=f"index file (default: <dir>/{INDEX_NAME})")
    parser.add_argument("--from-index", type=Path, default=None, help="download what this index lists and the log lacks")
    parser.add_argument("--dry-run", action="store_true", help="list what would be saved; download nothing")
    parser.add_argument("--freeze", action="store_true", help="write the manifest for the saved set and stop")
    args = parser.parse_args(argv)
    try:
        if args.freeze:
            count, digest = freeze(args.dir, args.manifest, max_per_namespace=args.max_per_namespace)
            print(f"Frozen: {count} samples written to {args.manifest}. Manifest SHA-256: {digest}")
            return 0
        settings = Settings(_env_file=None)
        if args.index_only:
            index_file = args.index_file or args.dir / INDEX_NAME
            with SafeHttp(settings) as http:
                result = index_new(index_file, settings, http, limit=max(args.limit, DEFAULT_INDEX_LIMIT),
                                   page_size=args.page_size, max_pages=max(args.max_pages, DEFAULT_INDEX_PAGES))
            print(f"Indexed {result.saved} new versions, already had {result.already_seen}, "
                  f"malformed search entries {result.malformed}, pages read {result.pages}.")
            print(f"Stopped because: {result.stopped_because}.")
            return 0
        if args.from_index is not None:
            with SafeHttp(settings) as http:
                result = fetch_from_index(args.from_index, args.dir, settings, http, limit=args.limit,
                                          delay_s=args.delay)
            print(f"Saved {result.saved} new archives, skipped {result.skipped} (reasons are in the log), "
                  f"already had {result.already_seen}, malformed index records {result.malformed}.")
            print(f"Stopped because: {result.stopped_because}.")
            return 0
        with SafeHttp(settings) as http:
            result = collect(args.dir, settings, http, limit=args.limit, page_size=args.page_size,
                             max_pages=args.max_pages, dry_run=args.dry_run, delay_s=args.delay)
    except WindowError as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 2
    except IngestError as error:
        print(f"Stopped: Open VSX could not be read ({error})", file=sys.stderr)
        return 2
    verb = "would save" if args.dry_run else "saved"
    print(f"{verb.capitalize()} {result.saved} new archives, skipped {result.skipped} (reasons are in the log), "
          f"already had {result.already_seen}, malformed search entries {result.malformed}, pages read {result.pages}.")
    print(f"Stopped because: {result.stopped_because}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
