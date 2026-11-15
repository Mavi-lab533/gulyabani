"""Tests for capability classes and the Possession signal (tasks 7.1, 7.2, 7.8).

Synthetic archives only. No network, nothing executed.
"""

from __future__ import annotations

import json
import pytest

from gulyabani.archive_reader import read_archive
from gulyabani.config import Settings
from gulyabani.filter import fingerprint as fp_module
from gulyabani.filter.fingerprint import (
    CAPABILITY_CLASSES,
    capability_classes,
    detect_possession,
    gained_classes,
)
from gulyabani.models import ArchiveContents, Fingerprint
from gulyabani.version_diff import compute_added_lines
from tests.conftest import make_vsix

MANIFEST = "extension/package.json"


def fp(**kwargs) -> Fingerprint:
    base = dict(
        extension_id="acme.tool@1.0.0",
        network_refs=[],
        file_path_refs=[],
        child_process_calls=[],
        activation_events=["onCommand:x"],
        has_obfuscation=False,
        has_native_binary=False,
        published_with_trusted_publishing=False,
    )
    base.update(kwargs)
    return Fingerprint(**base)


ALL_FIVE = dict(
    network_refs=["evil.example.invalid"],
    child_process_calls=["extension/a.js:spawn"],
    activation_events=["*"],
    has_obfuscation=True,
    has_native_binary=True,
)


def archive(files: dict[str, str], manifest: dict | None = None) -> ArchiveContents:
    all_files: dict[str, str | bytes] = {MANIFEST: json.dumps(manifest or {"name": "tool"}, indent=2)}
    all_files.update(files)
    return read_archive(make_vsix(all_files))


# --- 7.1 capability classes -------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"network_refs": ["new.example.invalid"]}, ["new_network_host"]),
        ({"child_process_calls": ["extension/a.js:exec"]}, ["new_child_process"]),
        ({"has_obfuscation": True}, ["new_obfuscation"]),
        ({"activation_events": ["*"]}, ["new_wildcard_activation"]),
        ({"activation_events": ["onStartupFinished"]}, ["new_wildcard_activation"]),
        ({"has_native_binary": True}, ["new_native_binary"]),
    ],
)
def test_each_class_alone(change, expected) -> None:
    assert gained_classes(fp(), fp(**change)) == expected


def test_no_change_gains_nothing() -> None:
    assert gained_classes(fp(**ALL_FIVE), fp(**ALL_FIVE)) == []


def test_all_five_classes_in_fixed_order() -> None:
    assert gained_classes(fp(), fp(**ALL_FIVE)) == list(CAPABILITY_CLASSES)


def test_allowlisted_host_is_not_a_class() -> None:
    target = fp(network_refs=["github.com", "open-vsx.org"])
    assert gained_classes(fp(), target) == []
    assert capability_classes(target) == frozenset()


def test_custom_allowlist_replaces_the_default() -> None:
    target = fp(network_refs=["api.acme.invalid"])
    assert gained_classes(fp(), target, allowlist=["api.acme.invalid"]) == []
    assert gained_classes(fp(), target, allowlist=[]) == ["new_network_host"]


def test_host_already_in_prior_is_not_new() -> None:
    both = fp(network_refs=["evil.example.invalid"])
    assert gained_classes(both, both) == []


def test_new_host_next_to_an_old_one_is_gained() -> None:
    prior = fp(network_refs=["old.example.invalid"])
    target = fp(network_refs=["new.example.invalid", "old.example.invalid"])
    assert gained_classes(prior, target) == ["new_network_host"]


def test_prior_allowlisted_host_does_not_hide_a_new_host() -> None:
    prior = fp(network_refs=["github.com"])
    target = fp(network_refs=["github.com", "new.example.invalid"])
    assert gained_classes(prior, target) == ["new_network_host"]


def test_class_present_in_both_is_not_gained() -> None:
    prior = fp(has_obfuscation=True)
    assert gained_classes(prior, fp(has_obfuscation=True, has_native_binary=True)) == ["new_native_binary"]


def test_a_class_that_disappeared_is_not_gained() -> None:
    assert gained_classes(fp(**ALL_FIVE), fp()) == []


# --- 7.2 the signal ---------------------------------------------------------------


def test_no_gain_gives_no_signal() -> None:
    assert detect_possession(fp(), fp()) is None


@pytest.mark.parametrize(
    ("count", "severity"), [(1, "medium"), (2, "high"), (5, "high")]
)
def test_severity_by_gained_count(count: int, severity: str) -> None:
    keys = ["network_refs", "child_process_calls", "activation_events", "has_obfuscation", "has_native_binary"]
    target = fp(**{k: ALL_FIVE[k] for k in keys[:count]})
    signal = detect_possession(fp(), target)
    assert signal is not None
    assert signal.signal_type == "possession"
    assert signal.severity == severity
    assert len(signal.extra["gained_classes"]) == count
    assert signal.extra["divergence_metric"] == count / 5
    assert signal.file_path is None and signal.line_number is None
    assert len(signal.evidence_text) <= 200


def test_five_classes_are_named_in_plain_words() -> None:
    signal = detect_possession(fp(), fp(**ALL_FIVE))
    assert signal is not None
    for phrase in ("new network host", "starts other programs", "encoded blobs", "every start", "native binary"):
        assert phrase in signal.evidence_text


def test_missing_prior_or_target_skips() -> None:
    assert detect_possession(None, fp(**ALL_FIVE)) is None
    assert detect_possession(fp(), None) is None
    assert detect_possession(None, None) is None


def test_failed_target_fingerprint_gives_no_signal() -> None:
    # A failed computation leaves no fingerprint (task 5.3), which is `None` here.
    from gulyabani.filter.fingerprint import FingerprintResult

    failed = FingerprintResult("acme.tool@2.0.0", None, error="boom")
    assert failed.excluded_from_possession
    assert detect_possession(fp(), failed.fingerprint) is None


def test_divergence_metric_does_not_decide_severity() -> None:
    one = detect_possession(fp(), fp(has_native_binary=True))
    two = detect_possession(fp(), fp(has_native_binary=True, has_obfuscation=True))
    assert one is not None and two is not None
    assert (one.severity, two.severity) == ("medium", "high")


def test_same_input_gives_same_signal() -> None:
    assert detect_possession(fp(), fp(**ALL_FIVE)) == detect_possession(fp(), fp(**ALL_FIVE))


def test_manifest_hosts_count_as_allowed_when_an_archive_is_given() -> None:
    target_archive = archive({}, {"name": "tool", "homepage": "https://tool.acme.invalid/"})
    target = fp(network_refs=["tool.acme.invalid"])
    assert detect_possession(fp(), target, target_archive=target_archive) is None
    assert detect_possession(fp(), target) is not None


# --- 7.8 locations ----------------------------------------------------------------

SETTINGS = Settings()


def lines_of(count: int, template: str) -> str:
    return "\n".join(template.format(i=i) for i in range(count)) + "\n"


def possession_with_archives(prior_files, target_files, prior_fp, target_fp, **manifests):
    prior = archive(prior_files, manifests.get("prior_manifest"))
    target = archive(target_files, manifests.get("target_manifest"))
    added = compute_added_lines(target, prior)
    return detect_possession(
        prior_fp, target_fp, added_lines=added, target_archive=target, settings=SETTINGS
    )


def test_locations_cap_at_three_per_class_with_several_classes() -> None:
    code = (
        'const cp = require("child_process");\n'
        + lines_of(5, 'fetch("https://c{i}.example.invalid/x");')
        + lines_of(5, 'cp.spawn("run{i}");')
    )
    manifest = {"name": "tool", "activationEvents": ["onCommand:x", "*"]}
    signal = possession_with_archives(
        {"extension/a.js": "// old\n"},
        {"extension/a.js": code},
        fp(),
        fp(
            network_refs=[f"c{i}.example.invalid" for i in range(5)],
            child_process_calls=["extension/a.js:spawn"],
            activation_events=["onCommand:x", "*"],
        ),
        target_manifest=manifest,
    )
    assert signal is not None and signal.severity == "high"
    locations = signal.extra["locations"]
    assert set(locations) == {"new_network_host", "new_child_process", "new_wildcard_activation"}
    assert locations["new_network_host"] == [["extension/a.js", n] for n in (2, 3, 4)]
    assert locations["new_child_process"] == [["extension/a.js", n] for n in (7, 8, 9)]
    assert len(locations["new_wildcard_activation"]) == 1
    assert locations["new_wildcard_activation"][0][0] == MANIFEST


def test_class_without_an_introducing_line_has_an_empty_list() -> None:
    signal = possession_with_archives(
        {"extension/a.js": "// old\n"},
        {"extension/a.js": "// old\n"},
        fp(),
        fp(has_native_binary=True),
    )
    assert signal is not None
    assert signal.extra["locations"] == {"new_native_binary": []}


def test_added_line_is_located_and_moved_line_is_not() -> None:
    old = 'const cp = require("child_process");\ncp.exec("a");\n'
    moved = 'cp.exec("a");\nconst cp = require("child_process");\n'
    target_fp = fp(child_process_calls=["extension/a.js:exec"])
    same = possession_with_archives({"extension/a.js": old}, {"extension/a.js": moved}, fp(), target_fp)
    assert same is not None and same.extra["locations"]["new_child_process"] == []
    added = possession_with_archives(
        {"extension/a.js": 'const cp = require("child_process");\n'},
        {"extension/a.js": old},
        fp(),
        target_fp,
    )
    assert added is not None and added.extra["locations"]["new_child_process"] == [["extension/a.js", 2]]


def test_no_prior_archive_gives_no_added_lines_and_empty_locations() -> None:
    target = archive({"extension/a.js": 'const cp = require("child_process");\ncp.exec("a");\n'})
    signal = detect_possession(
        fp(),
        fp(child_process_calls=["extension/a.js:exec"]),
        added_lines=compute_added_lines(target, None),
        target_archive=target,
        settings=SETTINGS,
    )
    assert signal is not None
    assert signal.extra["locations"] == {"new_child_process": []}


def test_locations_are_ordered_by_path_then_line() -> None:
    files = {
        "extension/b.js": 'fetch("https://b1.example.invalid/");\nfetch("https://b2.example.invalid/");\n',
        "extension/a.js": 'fetch("https://a1.example.invalid/");\n',
    }
    signal = possession_with_archives(
        {"extension/a.js": "//\n"},
        files,
        fp(),
        fp(network_refs=["a1.example.invalid", "b1.example.invalid", "b2.example.invalid"]),
    )
    assert signal is not None
    assert signal.extra["locations"]["new_network_host"] == [
        ["extension/a.js", 1],
        ["extension/b.js", 1],
        ["extension/b.js", 2],
    ]


def test_total_location_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    # With the stated numbers (3 per class, 4 classes that can have lines) the total of 15
    # cannot be reached, so this lowers the cap to check that the rule is applied.
    monkeypatch.setattr(fp_module, "MAX_LOCATIONS_TOTAL", 4)
    code = 'const cp = require("child_process");\n' + lines_of(3, 'fetch("https://c{i}.example.invalid/x");')
    code += lines_of(3, "cp.spawn('r{i}');")
    signal = possession_with_archives(
        {"extension/a.js": "//\n"},
        {"extension/a.js": code},
        fp(),
        fp(network_refs=["c0.example.invalid", "c1.example.invalid", "c2.example.invalid"], child_process_calls=["x:spawn"]),
    )
    assert signal is not None
    locations = signal.extra["locations"]
    assert len(locations["new_network_host"]) == 3
    assert len(locations["new_child_process"]) == 1
    assert sum(len(v) for v in locations.values()) == 4


def test_severity_and_skip_rules_unchanged_by_locations() -> None:
    target = archive({"extension/a.js": 'fetch("https://x.example.invalid/");\n'})
    one = detect_possession(
        fp(), fp(network_refs=["x.example.invalid"]),
        added_lines=compute_added_lines(target, archive({})), target_archive=target, settings=SETTINGS,
    )
    assert one is not None and one.severity == "medium"
    assert detect_possession(None, fp(**ALL_FIVE), added_lines=[], target_archive=target) is None
