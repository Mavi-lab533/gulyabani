"""Tests for the Reachability_Tracer (tasks 12.8 and 12.13)."""

from __future__ import annotations

import json

from gulyabani.court.reachability import (
    MAX_DEPTH,
    ReachabilityResult,
    annotate_reachability,
    entry_points,
    reachability_of,
    static_specifiers,
    trace_reachability,
)
from gulyabani.models import Excerpt
from tests.court_helpers import archive_of

A = "extension/src/a.js"
B = "extension/src/b.js"
C = "extension/src/c.js"
LOOSE = "extension/src/loose.js"


def trace(files: dict[str, str | bytes], manifest: dict | None = None) -> ReachabilityResult:
    return trace_reachability(archive_of(files, manifest or {"name": "x", "main": "./src/a.js"}))


def test_entry_file_is_reachable() -> None:
    result = trace({A: "console.log(1);"})
    assert result.reachable == {A} and result.unresolved is False


def test_two_hop_import_is_followed() -> None:
    result = trace({A: 'const b = require("./b");', B: 'import c from "./c.js";', C: "x", LOOSE: "y"})
    assert result.reachable == {A, B, C}


def test_cycles_end() -> None:
    result = trace({A: 'require("./b")', B: 'require("./a")'})
    assert result.reachable == {A, B}


def test_unreferenced_file_is_not_reachable() -> None:
    result = trace({A: "1;", LOOSE: "2;"})
    assert LOOSE not in result.reachable
    assert reachability_of(LOOSE, result) == "not-reachable"


def test_dynamic_require_sets_unresolved() -> None:
    result = trace({A: "const n = './b'; require(n);", B: "1;"})
    assert result.unresolved is True
    assert reachability_of(B, result) == "indeterminate"
    assert reachability_of(A, result) == "reachable"


def test_template_literal_require_is_dynamic() -> None:
    assert trace({A: "require(`./x${y}`);"}).unresolved is True


def test_a_native_binary_that_is_required_is_in_the_set() -> None:
    result = trace({A: 'require("../build/addon.node");', "extension/build/addon.node": b"\x00\x01"})
    assert "extension/build/addon.node" in result.reachable


def test_missing_main_target_is_ignored_and_nothing_is_known() -> None:
    result = trace({LOOSE: "1;"}, {"name": "x", "main": "./missing.js"})
    assert result.reachable == set() and result.unresolved is True
    assert reachability_of(LOOSE, result) == "indeterminate"


def test_no_entry_point_means_nothing_is_known() -> None:
    result = trace({LOOSE: "1;"}, {"name": "x"})
    assert result.reachable == set() and result.unresolved is True


def test_main_and_browser_are_both_entries() -> None:
    result = trace({A: "1;", B: "2;"}, {"name": "x", "main": "./src/a", "browser": "./src/b.js"})
    assert result.reachable == {A, B}


def test_entry_without_extension_and_index_files_resolve() -> None:
    files = {"extension/out/index.js": "1;", A: 'require("./lib")', "extension/src/lib/index.js": "2;"}
    assert "extension/src/lib/index.js" in trace(files).reachable
    assert entry_points(archive_of(files, {"main": "./out"})) == ["extension/out/index.js"]


def test_bare_module_is_found_in_node_modules_and_builtins_are_ignored() -> None:
    files = {A: 'require("vscode"); require("left-pad"); require("fs");', "extension/node_modules/left-pad.js": "1;"}
    result = trace(files)
    assert result.reachable == {A, "extension/node_modules/left-pad.js"}
    assert result.unresolved is False


def test_depth_limit_marks_the_result_unresolved() -> None:
    files = {f"extension/src/n{i}.js": f'require("./n{i + 1}");' for i in range(MAX_DEPTH + 3)}
    result = trace(files, {"name": "x", "main": "./src/n0.js"})
    assert f"extension/src/n{MAX_DEPTH}.js" in result.reachable
    assert f"extension/src/n{MAX_DEPTH + 1}.js" not in result.reachable
    assert result.unresolved is True


def test_specifier_forms() -> None:
    text = (
        'import a from "./a"; import "./side"; export * from "./re"; const x = import("./dyn"); '
        'const y = require("./r");'
    )
    assert static_specifiers(text) == ["./a", "./side", "./re", "./dyn", "./r"]


def test_an_unparseable_manifest_value_gives_no_entry() -> None:
    assert entry_points(archive_of({A: "1;"}, json.dumps({"main": 5}))) == []


# --- annotation (12.8) --------------------------------------------------------------------------


def test_excerpts_are_annotated_and_metadata_stays_none() -> None:
    result = trace({A: "1;", LOOSE: "2;"})
    excerpts = [
        Excerpt(1, "<metadata>", 0, 0, "t", kind="metadata"),
        Excerpt(2, A, 1, 1, "t"),
        Excerpt(3, LOOSE, 1, 1, "t"),
        Excerpt(4, "extension/package.json", 1, 1, "t", kind="manifest"),
    ]
    annotate_reachability(excerpts, result)
    assert [e.reachability for e in excerpts] == [None, "reachable", "not-reachable", None]
