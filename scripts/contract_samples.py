"""Contract sample collector (Group D of the measurement plan).

Downloads two public sets of Solidity files into `samples/contracts/` (never committed) before the measurement
harness runs. The harness itself never downloads (see docs/measurement-protocol.md).

    uv run python scripts/contract_samples.py fetch     # download both sets once
    uv run python scripts/contract_samples.py freeze    # write measurements/contracts-manifest.json

The two sets, fixed before any sample was scanned:

- known_bad: every `.sol` file in the `dataset/` folder of SmartBugs Curated (github.com/smartbugs/smartbugs-curated),
  a public research set of Solidity contracts annotated with vulnerabilities. The exact commit is looked up once and
  written to the log. The whole set is used, none are picked by hand.
- known_good: the fixed list `OPENZEPPELIN_FILES` below, from the latest release of OpenZeppelin Contracts
  (github.com/OpenZeppelin/openzeppelin-contracts, MIT License). The release tag is looked up once and written to
  the log. A file that is missing at that tag is recorded as failed and listed under "excluded"; it is never replaced.

Rules it keeps:
- Only https and only these hosts: api.github.com, codeload.github.com, raw.githubusercontent.com. Redirects are refused.
- Files are saved as bytes. Nothing is compiled, opened as code or run. Names inside the archive are checked
  against a strict pattern, so a crafted name cannot write outside the folder.
- `fetch` refuses to run twice. `freeze` refuses to overwrite a manifest and refuses if a saved file changed.
- Neither set is a claim about all contracts. The result is a count of flagged files, read by a person.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = ROOT / "samples" / "contracts"
DEFAULT_MANIFEST = ROOT / "measurements" / "contracts-manifest.json"
LOG_NAME = "contracts-fetch.jsonl"
MANIFEST_FORMAT = 1
ALLOWED_HOSTS = frozenset({"api.github.com", "codeload.github.com", "raw.githubusercontent.com"})
MAX_FILE_BYTES = 1_000_000
MAX_ARCHIVE_BYTES = 20_000_000
SMARTBUGS_REPO = "smartbugs/smartbugs-curated"
OPENZEPPELIN_REPO = "OpenZeppelin/openzeppelin-contracts"

# Fixed before any sample was scanned. Widely used library files, chosen for being widely used, not for how they scan.
# Some contain low-level calls on purpose (proxies, Address): they stay in the list.
OPENZEPPELIN_FILES = (
    "token/ERC20/ERC20.sol",
    "token/ERC20/utils/SafeERC20.sol",
    "token/ERC20/extensions/ERC4626.sol",
    "token/ERC721/ERC721.sol",
    "token/ERC1155/ERC1155.sol",
    "access/Ownable.sol",
    "access/AccessControl.sol",
    "utils/ReentrancyGuard.sol",
    "utils/Address.sol",
    "utils/Create2.sol",
    "utils/Multicall.sol",
    "utils/cryptography/ECDSA.sol",
    "utils/math/Math.sol",
    "proxy/Proxy.sol",
    "proxy/ERC1967/ERC1967Utils.sol",
    "proxy/utils/UUPSUpgradeable.sol",
    "finance/VestingWallet.sol",
    "governance/Governor.sol",
)

_ARCHIVE_MEMBER = re.compile(r"^[^/]+/dataset/([a-z_]+)/([A-Za-z0-9][A-Za-z0-9._-]*\.sol)\Z")
_SHA = re.compile(r"^[0-9a-f]{40}\Z")
_TAG = re.compile(r"^v[0-9][0-9A-Za-z.+_-]*\Z")
_OZ_PATH = re.compile(r"^[A-Za-z0-9/_-]+\.sol\Z")

Fetch = Callable[[str, int], bytes]


class SampleError(Exception):
    """The collection cannot continue. The message is plain English."""


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would leave the allowed hosts, so it is answered with the redirect's own HTTP error."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:  # type: ignore[override]
        return None


def https_fetch(url: str, max_bytes: int) -> bytes:
    """Read one URL. https only, allowed hosts only, no redirects, at most `max_bytes`."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise SampleError(f"refused to read {parts.hostname or 'this address'}: not an allowed host")
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "gulyabani-measurement", "Accept": "*/*"})
    try:
        with opener.open(request, timeout=30) as response:  # noqa: S310 (scheme and host checked above)
            body = response.read(max_bytes + 1)
    except urllib.error.HTTPError as error:
        raise SampleError(f"{parts.hostname} answered HTTP {error.code}") from None
    except (urllib.error.URLError, OSError) as error:
        raise SampleError(f"{parts.hostname} could not be reached ({type(error).__name__})") from None
    if len(body) > max_bytes:
        raise SampleError(f"{parts.hostname}: the answer is larger than {max_bytes} bytes")
    return body


def _json(raw: bytes, what: str) -> dict:
    try:
        data = json.loads(raw)
    except ValueError:
        raise SampleError(f"{what}: the answer is not JSON") from None
    if not isinstance(data, dict):
        raise SampleError(f"{what}: the answer has an unexpected shape")
    return data


def _write_line(path: Path, record: dict) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def _save(folder: Path, name: str, data: bytes) -> str:
    target = folder / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def fetch_all(folder: Path, fetch: Fetch = https_fetch, clock: Callable[[], datetime] = utc_now) -> tuple[int, int]:
    """Download both sets. Returns (files saved, files that failed). Refuses to run when a log already exists."""
    log = folder / LOG_NAME
    if log.exists():
        raise SampleError(f"{LOG_NAME} already exists; the contract samples are fetched once")
    folder.mkdir(parents=True, exist_ok=True)

    commit = str(_json(fetch(f"https://api.github.com/repos/{SMARTBUGS_REPO}/commits/main", 1_000_000), "SmartBugs commit").get("sha"))
    if not _SHA.match(commit):
        raise SampleError("SmartBugs commit: no valid commit id in the answer")
    tag = str(_json(fetch(f"https://api.github.com/repos/{OPENZEPPELIN_REPO}/releases/latest", 1_000_000), "OpenZeppelin release").get("tag_name"))
    if not _TAG.match(tag):
        raise SampleError("OpenZeppelin release: no valid tag in the answer")
    _write_line(log, {"type": "header", "format": 1, "started_utc": iso(clock()),
                      "smartbugs_commit": commit, "openzeppelin_tag": tag})
    saved = failed = 0

    archive = fetch(f"https://codeload.github.com/{SMARTBUGS_REPO}/zip/{commit}", MAX_ARCHIVE_BYTES)
    try:
        zipped = zipfile.ZipFile(io.BytesIO(archive))
    except zipfile.BadZipFile:
        raise SampleError("SmartBugs archive: not a valid zip file") from None
    with zipped:
        members = sorted(
            (match.group(1), match.group(2), info)
            for info in zipped.infolist() if (match := _ARCHIVE_MEMBER.match(info.filename))
        )
        for category, file_name, info in members:
            sample_id = f"sb:{category}/{file_name}"
            if info.file_size > MAX_FILE_BYTES:
                _write_line(log, {"type": "failed", "id": sample_id, "error": "file is larger than the size limit"})
                failed += 1
                continue
            data = zipped.read(info)
            relative = f"smartbugs/{category}__{file_name}"
            _write_line(log, {"type": "saved", "id": sample_id, "set": "smartbugs", "file": relative,
                              "sha256": _save(folder, relative, data), "bytes": len(data), "category": category})
            saved += 1

    for path in OPENZEPPELIN_FILES:
        sample_id = f"oz:{path}"
        if not _OZ_PATH.match(path):
            raise SampleError(f"the list holds an unsafe path: {path}")
        try:
            data = fetch(f"https://raw.githubusercontent.com/{OPENZEPPELIN_REPO}/{tag}/contracts/{path}", MAX_FILE_BYTES)
        except SampleError as error:
            _write_line(log, {"type": "failed", "id": sample_id, "error": str(error)})
            failed += 1
            continue
        relative = f"openzeppelin/{path.replace('/', '__')}"
        _write_line(log, {"type": "saved", "id": sample_id, "set": "openzeppelin", "file": relative,
                          "sha256": _save(folder, relative, data), "bytes": len(data)})
        saved += 1
    return saved, failed


def read_log(folder: Path) -> tuple[dict, list[dict], list[dict]]:
    """(header, saved records, failed records)."""
    path = folder / LOG_NAME
    if not path.exists():
        raise SampleError(f"{LOG_NAME} does not exist; run fetch first")
    header: dict = {}
    saved: list[dict] = []
    failed: list[dict] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            raise SampleError(f"{LOG_NAME} line {number} is not valid JSON") from None
        kind = record.get("type") if isinstance(record, dict) else None
        if kind == "header":
            header = record
        elif kind == "saved":
            saved.append(record)
        elif kind == "failed":
            failed.append(record)
    if not header:
        raise SampleError(f"{LOG_NAME} has no header line")
    return header, saved, failed


def freeze(folder: Path, manifest_path: Path, clock: Callable[[], datetime] = utc_now) -> tuple[int, str]:
    """Write the manifest for the saved set. Returns (sample count, SHA-256 of the manifest)."""
    if manifest_path.exists():
        raise SampleError(f"{manifest_path.name} already exists; a frozen set is never changed")
    header, saved, failed = read_log(folder)
    if not saved:
        raise SampleError("nothing is saved, so there is nothing to freeze")
    samples = []
    for record in sorted(saved, key=lambda r: str(r["id"])):
        path = folder / str(record["file"])
        if not path.exists():
            raise SampleError(f"{record['file']} is missing; the set cannot be frozen")
        if hashlib.sha256(path.read_bytes()).hexdigest() != record["sha256"]:
            raise SampleError(f"{record['file']} no longer matches its recorded SHA-256; the set cannot be frozen")
        try:
            relative = path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            relative = path.resolve().as_posix()
        if record["set"] == "smartbugs":
            label = "known_bad"
            reason = (f"SmartBugs Curated, category {record['category']}, commit {header['smartbugs_commit']}; "
                      f"annotated as vulnerable by the dataset; SHA-256 {record['sha256']}")
        else:
            label = "known_good"
            reason = (f"OpenZeppelin Contracts {header['openzeppelin_tag']}, widely used library file; "
                      f"SHA-256 {record['sha256']}")
        samples.append({"id": record["id"], "kind": "contract", "path": relative, "label": label, "reason": reason})
    excluded = [{"id": r["id"], "reason": r["error"]} for r in sorted(failed, key=lambda r: str(r["id"]))]
    body = json.dumps({"format": MANIFEST_FORMAT, "frozen_utc": iso(clock()),
                       "smartbugs_commit": header["smartbugs_commit"], "openzeppelin_tag": header["openzeppelin_tag"],
                       "excluded": excluded, "samples": samples}, indent=2) + "\n"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(body, encoding="utf-8", newline="\n")
    return len(samples), hashlib.sha256(body.encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect and freeze the contract samples (Group D).")
    parser.add_argument("command", choices=("fetch", "freeze"))
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="where the samples are saved")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="where freeze writes the manifest")
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch":
            saved, failed = fetch_all(args.dir)
            print(f"Saved {saved} files, {failed} failed. Details: {args.dir / LOG_NAME}")
        else:
            count, digest = freeze(args.dir, args.manifest)
            print(f"Froze {count} samples into {args.manifest} (manifest SHA-256 {digest}).")
    except SampleError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
