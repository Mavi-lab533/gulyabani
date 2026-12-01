"""Offline measurement harness (Group 29).

Runs Gulyabani over a fixed, pre-declared sample set and records what it did, one JSON Lines file per run.
Every number used in the README or in other text must come from a recorded run, never from memory.

Run from the repository root:

    uv run python scripts/measure.py --manifest measurements/manifest.json
    uv run python scripts/measure.py --manifest measurements/manifest.json --ai

Then print the raw counts with `uv run python scripts/measure_summary.py measurements/<run file>`.

Rules it keeps (see docs/measurement-protocol.md):
- It never downloads anything and never runs extension code. It only reads local files that already exist.
  Extensions are read as .vsix archives in memory, offline, the same way the MCP `scan_archive` tool does.
  A missing file is recorded as an error for that sample and the run continues.
- It uses the same scan code as the CLI: `run_scan` for extensions and `build_contract_card` for contracts.
  The AI court is off unless `--ai` is given.
- A scan that raises or cannot finish is recorded as verdict "error". It is never recorded as clean.
- When the AI court ran, its verdict stage, confidence, reasons and debate summary are written too
  (`court_verdict_stage`, `court_confidence`, `court_reasons`, `court_debate_summary`). They are null otherwise.
  Rows written before this field existed do not have the text; it was not stored then.
- Token usage is recorded only when the AI adapter exposes a `token_usage` attribute. The adapter does not
  today, so the field is null. It is never estimated.
- Nothing from the environment and no API key is written. Only the host part of the base URL is recorded.
- The SHA-256 of the manifest is written into the header line and into every sample line.

Known limits (also in docs/measurement-protocol.md):
- Offline extension scans have no earlier version and no network, so the version diff and the Evil Twin
  checks are skipped and the card says so. An extension can therefore be "suspicious", "malicious" or
  "could_not_be_checked", but never "clean". The saved Open VSX malicious-list copy is read from the
  database at DATABASE_PATH when there is one. Its status is recorded with each extension sample.
- Every extension sample records `malicious_list_used` and `malicious_list_saved_at`. Without a saved copy they
  are false and null, which means the check was skipped, never "not on the list". Contract samples get null.
- The Contract Gate has no ruleset version, so `ruleset_version` is null for contract samples.
- With the AI court off, provider, model and base URL host are null: they were not used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow `python scripts/measure.py` from the repository root
    sys.path.insert(0, str(ROOT))

from gulyabani import ai_adapter  # noqa: E402
from gulyabani.ai_adapter import AIAdapter, ProviderFactory  # noqa: E402
from gulyabani.cli import _contract_output_verdict, output_verdict  # noqa: E402
from gulyabani.config import Settings, redact_secrets  # noqa: E402
from gulyabani.constants import RULESET_VERSION  # noqa: E402
from gulyabani.contract_pipeline import build_contract_card, read_source  # noqa: E402
from gulyabani.ingester import IngestResult  # noqa: E402
from gulyabani.mcp_server import (  # noqa: E402
    VERSION_DIFF_SKIPPED,
    OfflineHttp,
    _copy_saved_list,
    _load_saved_list,
    _read_local,
    _record,
    _Unreadable,
)
from gulyabani.models import XRayCard  # noqa: E402
from gulyabani.pipeline import PipelineDeps, run_scan  # noqa: E402
from gulyabani.scrub import scrub  # noqa: E402

MANIFEST_FORMAT = 1
KINDS = ("contract", "extension")
LABELS = ("known_bad", "known_good", "unlabelled")
ERROR_VERDICT = "error"
DEFAULT_OUT_DIR = ROOT / "measurements"
MAX_TEXT_CHARS = 300  # error messages and notes are cut to this length before they are written


class ManifestError(Exception):
    """The manifest cannot be used. The run does not start. The message is plain English."""


@dataclass(frozen=True)
class Sample:
    id: str
    kind: str
    path: str
    label: str
    reason: str


# --- manifest ---------------------------------------------------------------------------------------------------


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _text_field(entry: Any, key: str, position: int) -> str:
    value = entry.get(key) if isinstance(entry, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise ManifestError(f"sample {position}: '{key}' must be a non-empty string")
    return value.strip()


def parse_manifest(data: Any) -> list[Sample]:
    """The samples of a manifest. Raises ManifestError for anything that is not a well-formed manifest."""
    if not isinstance(data, dict) or data.get("format") != MANIFEST_FORMAT:
        raise ManifestError(f"the manifest must be a JSON object with \"format\": {MANIFEST_FORMAT}")
    entries = data.get("samples")
    if not isinstance(entries, list):
        raise ManifestError("the manifest must have a \"samples\" list")
    samples: list[Sample] = []
    for position, entry in enumerate(entries, 1):
        sample = Sample(
            _text_field(entry, "id", position), _text_field(entry, "kind", position),
            _text_field(entry, "path", position), _text_field(entry, "label", position),
            _text_field(entry, "reason", position),
        )
        if sample.kind not in KINDS:
            raise ManifestError(f"sample '{sample.id}': kind must be one of {', '.join(KINDS)}")
        if sample.label not in LABELS:
            raise ManifestError(f"sample '{sample.id}': label must be one of {', '.join(LABELS)}")
        if any(sample.id == earlier.id for earlier in samples):
            raise ManifestError(f"sample id '{sample.id}' is used twice")
        samples.append(sample)
    return samples


def load_manifest(path: Path) -> tuple[list[Sample], str]:
    """(samples, SHA-256 of the manifest file's bytes)."""
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ManifestError(f"the manifest could not be read ({error.strerror or type(error).__name__})") from None
    try:
        data = json.loads(raw)
    except ValueError:
        raise ManifestError("the manifest is not valid JSON") from None
    return parse_manifest(data), hashlib.sha256(raw).hexdigest()


# --- AI bookkeeping ---------------------------------------------------------------------------------------------


@dataclass
class AICounter:
    """Counts measured AI activity for one sample. Nothing here is estimated."""

    calls_that_reached_provider: int = 0
    provider_attempts: int = 0

    @property
    def retries(self) -> int:
        """Attempts beyond the first one of each call. A call that never reached the provider adds none."""
        return max(self.provider_attempts - self.calls_that_reached_provider, 0)


class CountingAdapter:
    """Wraps an adapter and counts how many provider attempts each `call` needed."""

    def __init__(self, inner: Any, counter: AICounter) -> None:
        self.inner = inner
        self.counter = counter

    @property
    def token_usage(self) -> Any:
        return getattr(self.inner, "token_usage", None)

    def call(self, *args: Any, **kwargs: Any) -> Any:
        before = self.counter.provider_attempts
        try:
            return self.inner.call(*args, **kwargs)
        finally:
            if self.counter.provider_attempts > before:
                self.counter.calls_that_reached_provider += 1


def counting_providers(providers: dict[str, ProviderFactory], counter: AICounter) -> dict[str, ProviderFactory]:
    """The same providers, each counting its attempts. The reply is passed through unchanged."""
    def wrap(factory: ProviderFactory) -> ProviderFactory:
        def make(settings: Settings) -> Any:
            provider = factory(settings)

            def call(request: Any) -> str:
                counter.provider_attempts += 1
                return provider(request)
            return call
        return make
    return {name: wrap(factory) for name, factory in providers.items()}


def adapter_factory_for(counter: AICounter, providers: dict[str, ProviderFactory] | None) -> Callable[[Settings], Any]:
    base = ai_adapter.DEFAULT_PROVIDERS if providers is None else providers

    def make(settings: Settings) -> Any:
        return CountingAdapter(AIAdapter(settings, counting_providers(base, counter)), counter)
    return make


def token_usage_of(adapter: Any) -> dict[str, int] | None:
    """The adapter's own token counts, or None when it exposes none. Never estimated."""
    usage = getattr(adapter, "token_usage", None)
    if isinstance(usage, dict) and all(isinstance(v, int) and not isinstance(v, bool) for v in usage.values()):
        return dict(usage)
    return None


def base_url_host(settings: Settings) -> str | None:
    """Only the host part of the base URL. Never the path, the query or any key."""
    if settings.llm_provider.strip().lower() != "openai":
        return None
    return urlsplit(ai_adapter.openai_base_url(settings)).hostname


# --- one sample -------------------------------------------------------------------------------------------------


def _cut(text: str, settings: Settings) -> str:
    safe = scrub(redact_secrets(text, settings), settings)
    return safe if len(safe) <= MAX_TEXT_CHARS else safe[: MAX_TEXT_CHARS - 1] + "…"


def saved_list_time(settings: Settings) -> str | None:
    """When the saved malicious-list copy was saved (ISO UTC), or None when there is no usable copy.

    None means "no copy". It never means "not on the list": without a copy the check is skipped.
    """
    saved = _load_saved_list(settings.database_path)
    if saved is None:
        return None
    moment = saved[1]
    moment = moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def scan_extension_file(    path: Path, settings: Settings, *, no_ai: bool, adapter_factory: Callable[[Settings], Any]
) -> XRayCard:
    """Scan a local .vsix in memory, offline. Raises _Unreadable when the archive cannot be read at all."""
    raw, meta = _read_local(str(path), settings)
    result = IngestResult(meta, _record(raw, meta), None)
    with tempfile.TemporaryDirectory(prefix="gulyabani-measure-") as folder:
        database = Path(folder) / "scan.db"
        _copy_saved_list(settings.database_path, database)  # read-only copy of the saved malicious list
        offline = settings.model_copy(update={"database_path": str(database)})
        deps = PipelineDeps(
            ingest=lambda *args, **kwargs: result,  # type: ignore[arg-type,return-value]
            http_factory=lambda _settings: OfflineHttp(),  # type: ignore[arg-type,return-value]
            adapter_factory=adapter_factory,
        )
        return run_scan(f"{meta.namespace}.{meta.name}", None, no_ai, offline, deps=deps,
                        extra_skipped=[VERSION_DIFF_SKIPPED])


def scan_contract_path(
    path: Path, name: str, settings: Settings, *, no_ai: bool, adapter_factory: Callable[[Settings], Any]
) -> XRayCard:
    """Scan one local Solidity file as text. The card is not stored anywhere."""
    text, unreadable = read_source(str(path))
    return build_contract_card(text, name, settings, no_ai=no_ai, adapter_factory=adapter_factory, unreadable=unreadable)


def _verdict_of(card: XRayCard, kind: str) -> str:
    return output_verdict(card) if kind == "extension" else _contract_output_verdict(card)


def _resolve(sample: Sample) -> Path:
    path = Path(sample.path)
    return path if path.is_absolute() else ROOT / path


def measure_sample(
    sample: Sample, manifest_sha256: str, settings: Settings, *, ai: bool,
    providers: dict[str, ProviderFactory] | None = None, clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    """Scan one sample and return its record. Never raises: a failure becomes verdict "error"."""
    started = clock()
    counter = AICounter()
    adapters: list[Any] = []

    def factory(s: Settings) -> Any:
        adapter = adapter_factory_for(counter, providers)(s)
        adapters.append(adapter)
        return adapter

    record: dict[str, Any] = {
        "record": "sample", "manifest_sha256": manifest_sha256, "sample_id": sample.id, "kind": sample.kind,
        "path": sample.path, "label": sample.label, "label_reason": sample.reason, "file_sha256": None,
        "verdict": ERROR_VERDICT, "error": None, "findings": [], "skipped_checks": [], "malicious_list_status": None,
        "malicious_list_used": None, "malicious_list_saved_at": None,
        "ai_enabled": ai, "ai_court_ran": False, "ai_court_note": None, "ai_retry_count": None,
        "ai_provider_attempts": None, "token_usage": None,
        "court_verdict_stage": None, "court_confidence": None, "court_reasons": None, "court_debate_summary": None,
        "ruleset_version": RULESET_VERSION if sample.kind == "extension" else None,
        "provider": settings.llm_provider.strip() or None if ai else None,
        "model": settings.llm_model.strip() or None if ai else None,
        "base_url_host": base_url_host(settings) if ai else None,
        "timestamp_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "duration_ms": None,
    }
    saved_at = saved_list_time(settings) if sample.kind == "extension" else None
    if sample.kind == "extension":
        record["malicious_list_used"] = False  # becomes True only when a scan finished with a saved copy
        record["malicious_list_saved_at"] = saved_at
    clock_start = time.perf_counter()
    try:
        path = _resolve(sample)
        if not path.is_file():
            raise FileNotFoundError("the sample file was not found")
        record["file_sha256"] = file_sha256(path)
        if sample.kind == "extension":
            card = scan_extension_file(path, settings, no_ai=not ai, adapter_factory=factory)
        else:
            card = scan_contract_path(path, sample.path, settings, no_ai=not ai, adapter_factory=factory)
        record.update(_card_fields(card, sample.kind, settings, counter, adapters, ai))
        if sample.kind == "extension":
            record["malicious_list_used"] = saved_at is not None
    except _Unreadable as error:
        record["error"] = _cut(f"the archive could not be read: {error}", settings)
    except FileNotFoundError as error:
        record["error"] = _cut(str(error), settings)
    except Exception as error:  # any failure is an "error" sample, never a clean one
        record["error"] = _cut(f"{type(error).__name__}: {error}", settings)
    record["duration_ms"] = round((time.perf_counter() - clock_start) * 1000, 3)
    return record


def _card_fields(
    card: XRayCard, kind: str, settings: Settings, counter: AICounter, adapters: list[Any], ai: bool
) -> dict[str, Any]:
    note = card.ai_court_note
    fields: dict[str, Any] = {
        "verdict": _verdict_of(card, kind),
        "findings": [{"rule_id": f.technical, "severity": f.severity} for f in card.findings],
        "skipped_checks": [_cut(s, settings) for s in card.skipped_checks],
        "ai_court_note": _cut(note, settings) if note else None,
        "ai_court_ran": ai and note is None and not card.ai_unavailable,
    }
    if card.malicious_list is not None:
        fields["malicious_list_status"] = card.malicious_list.status
    if fields["ai_court_ran"]:
        # The court's own words, so a later reader can see why it decided. Cut and scrubbed like every note.
        fields["court_verdict_stage"] = card.verdict.stage
        fields["court_confidence"] = card.verdict.confidence
        fields["court_reasons"] = [_cut(r, settings) for r in card.verdict.reasons]
        fields["court_debate_summary"] = _cut(card.debate_summary, settings) if card.debate_summary else None
    if ai:
        fields["ai_provider_attempts"] = counter.provider_attempts
        fields["ai_retry_count"] = counter.retries
        usages = [token_usage_of(a) for a in adapters]
        fields["token_usage"] = next((u for u in usages if u is not None), None)
    return fields


# --- a run ------------------------------------------------------------------------------------------------------


def run_file_name(moment: datetime, ai: bool) -> str:
    return f"run-{moment.strftime('%Y%m%dT%H%M%SZ')}-{'ai' if ai else 'noai'}.jsonl"


def _line(record: dict[str, Any], settings: Settings) -> str:
    """One JSON line. A last guard masks the API key and any secret-looking environment value."""
    return scrub(redact_secrets(json.dumps(record, sort_keys=True, ensure_ascii=False), settings), settings) + "\n"


def run_harness(
    manifest_path: Path, out_dir: Path, settings: Settings, *, ai: bool = False,
    providers: dict[str, ProviderFactory] | None = None, clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Path:
    """Measure every sample in the manifest and write one JSON Lines file. Returns the file's path.

    Raises ManifestError (before anything is written) when the manifest cannot be used, and
    FileExistsError when a result file with the same name already exists: a run is never overwritten.
    """
    samples, manifest_sha256 = load_manifest(manifest_path)
    started = clock()
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / run_file_name(started, ai)
    header = {
        "record": "run", "manifest_sha256": manifest_sha256, "manifest_path": manifest_path.name,
        "sample_count": len(samples), "ai_enabled": ai, "ruleset_version": RULESET_VERSION,
        "started_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with target.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(_line(header, settings))
        for sample in samples:
            handle.write(_line(measure_sample(sample, manifest_sha256, settings, ai=ai, providers=providers,
                                              clock=clock), settings))
            handle.flush()
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Gulyabani over a pre-declared local sample set and record the results.")
    parser.add_argument("--manifest", type=Path, required=True, help="The sample manifest (JSON).")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Where the result file goes.")
    parser.add_argument("--ai", action="store_true", help="Turn the AI court on. It is off by default.")
    args = parser.parse_args(argv)
    try:
        target = run_harness(args.manifest, args.out_dir, Settings(), ai=args.ai)
    except (ManifestError, FileExistsError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    print(f"Wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
