"""Reachability_Tracer: which files can the extension's entry point reach? (Requirement 7.6)

The entry points are the files named by `main` and `browser` in the manifest. The
tracer follows static `import` and `require` statements (depth 10, visited set, so
cycles end). It reads text only and never runs the code.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Only string-literal `require("x")`, `import ... from "x"`, `import "x"`, `export ...
  from "x"` and `import("x")` are followed. A `require` with a variable or a template
  literal sets `unresolved`, and every file outside the set is then "indeterminate".
- Bare module names are looked up only as `extension/node_modules/<name>` (file or
  `index` file). A package's own `main` field is not read.
- Files that VS Code loads by other means (for example `activationEvents` handlers
  declared in the manifest) are only found if an imported file reaches them.
- With no resolvable entry point, nothing is known, so every file is "indeterminate".
- Beyond depth 10 the walk stops and the result is marked `unresolved`.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import deque
from dataclasses import dataclass, field

from gulyabani.archive_reader import MANIFEST_PATH, extension_of
from gulyabani.models import ArchiveContents, Excerpt, Reachability

MAX_DEPTH = 10
CODE_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})
RESOLVE_EXTENSIONS = (".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx", ".json", ".node")
ENTRY_FIELDS = ("main", "browser")
EXTENSION_DIR = posixpath.dirname(MANIFEST_PATH)

_REQUIRE = re.compile(r"""\brequire\s*\(\s*(['"])([^'"\n]+)\1\s*\)""")
_IMPORT_FROM = re.compile(r"""\b(?:import|export)\b[^'"`;]*?\bfrom\s*(['"])([^'"\n]+)\1""")
_IMPORT_BARE = re.compile(r"""\bimport\s*(['"])([^'"\n]+)\1""")
_IMPORT_CALL = re.compile(r"""\bimport\s*\(\s*(['"])([^'"\n]+)\1\s*\)""")
_DYNAMIC = re.compile(r"""\b(?:require|import)\s*\(\s*(?!['"])""")


@dataclass
class ReachabilityResult:
    reachable: set[str] = field(default_factory=set)  # entry files, their imports, binary leaves
    unresolved: bool = False  # True when the graph could not be fully resolved


def static_specifiers(text: str) -> list[str]:
    """Module specifiers named by string literals, in source order, without duplicates."""
    found: list[tuple[int, str]] = []
    for pattern in (_REQUIRE, _IMPORT_FROM, _IMPORT_BARE, _IMPORT_CALL):
        found.extend((m.start(), m.group(2)) for m in pattern.finditer(text))
    return list(dict.fromkeys(spec for _, spec in sorted(found)))


def has_dynamic_import(text: str) -> bool:
    """True for `require(x)`, `import(x)` and template-literal arguments."""
    return _DYNAMIC.search(text) is not None


def _candidates(base: str) -> list[str]:
    options = [base]
    options += [base + ext for ext in RESOLVE_EXTENSIONS]
    options += [posixpath.join(base, "index" + ext) for ext in RESOLVE_EXTENSIONS]
    return options


def resolve_path(base: str, paths: set[str]) -> str | None:
    """The archive path that `base` names (exact, with an extension, or an index file)."""
    for option in _candidates(posixpath.normpath(base)):
        if option in paths:
            return option
    return None


def resolve_specifier(spec: str, importer: str, paths: set[str]) -> str | None:
    """The archive path a specifier points to, or None (built-in, missing, absolute)."""
    if spec.startswith("."):
        return resolve_path(posixpath.join(posixpath.dirname(importer), spec), paths)
    if spec.startswith("/") or ":" in spec:
        return None
    return resolve_path(posixpath.join(EXTENSION_DIR, "node_modules", spec), paths)


def entry_points(archive: ArchiveContents) -> list[str]:
    """Archive paths named by `main` and `browser`. Names that do not resolve are ignored."""
    entry = archive.entries.get(MANIFEST_PATH)
    if entry is None or not entry.is_text:
        return []
    try:
        manifest = json.loads(entry.content.lstrip("\ufeff"))  # type: ignore[union-attr]
    except ValueError:
        return []
    if not isinstance(manifest, dict):
        return []
    paths = set(archive.entries)
    found: list[str] = []
    for name in ENTRY_FIELDS:
        value = manifest.get(name)
        if isinstance(value, str) and value.strip():
            resolved = resolve_path(posixpath.join(EXTENSION_DIR, value.strip()), paths)
            if resolved and resolved not in found:
                found.append(resolved)
    return found


def trace_reachability(archive: ArchiveContents) -> ReachabilityResult:
    """Walk the static import graph from the entry points (depth 10, cycles safe)."""
    paths = set(archive.entries)
    entries = entry_points(archive)
    result = ReachabilityResult(unresolved=not entries)
    queue: deque[tuple[str, int]] = deque((p, 0) for p in entries)
    while queue:
        path, depth = queue.popleft()
        if path in result.reachable:
            continue
        result.reachable.add(path)
        entry = archive.entries[path]
        if not entry.is_text or extension_of(path) not in CODE_EXTENSIONS:
            continue  # binary files and data files are leaves
        text: str = entry.content  # type: ignore[assignment]
        if has_dynamic_import(text):
            result.unresolved = True
        targets = [t for t in (resolve_specifier(s, path, paths) for s in static_specifiers(text)) if t]
        if depth >= MAX_DEPTH:
            if any(t not in result.reachable for t in targets):
                result.unresolved = True
            continue
        queue.extend((t, depth + 1) for t in targets if t not in result.reachable)
    return result


def reachability_of(path: str, result: ReachabilityResult) -> Reachability:
    if path in result.reachable:
        return "reachable"
    return "indeterminate" if result.unresolved else "not-reachable"


def annotate_reachability(excerpts: list[Excerpt], result: ReachabilityResult) -> None:
    """Set `reachability` on every excerpt that shows a file. Metadata and manifest stay None."""
    for excerpt in excerpts:
        if excerpt.kind in ("metadata", "manifest"):
            excerpt.reachability = None
        else:
            excerpt.reachability = reachability_of(excerpt.file_path, result)
