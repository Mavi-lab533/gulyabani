"""Checks that all 29 correctness properties exist and are written the way the plan says (task 19.10).

Each property test sits in a `tests/test_*_properties.py` file, carries the comment
`# Feature: core-detection-pipeline, Property N: ...` and runs 100 examples (`@settings(max_examples=100...)`).
"""

from __future__ import annotations

import re
from pathlib import Path

TESTS = Path(__file__).parent
FEATURE = re.compile(r"^# Feature: core-detection-pipeline, Property (\d+)\b", re.MULTILINE)
PROPERTY_COUNT = 29


def property_files() -> list[Path]:
    return sorted(TESTS.glob("test_*_properties.py"))


def declared() -> dict[int, list[Path]]:
    found: dict[int, list[Path]] = {}
    for path in property_files():
        for match in FEATURE.finditer(path.read_text(encoding="utf-8")):
            found.setdefault(int(match.group(1)), []).append(path)
    return found


def test_all_29_properties_are_declared() -> None:
    found = declared()
    assert sorted(found) == list(range(1, PROPERTY_COUNT + 1)), f"missing: {sorted(set(range(1, 30)) - set(found))}"


def test_each_property_comment_is_followed_by_a_settings_decorator_with_100_examples() -> None:
    problems = []
    for path in property_files():
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if not FEATURE.match(line):
                continue
            end = index + 1
            while end < len(lines) and lines[end].startswith("#"):
                end += 1  # the comment may continue over several lines
            if not re.match(r"@settings\(.*max_examples=100", lines[end]):
                problems.append(f"{path.name}:{index + 1}: {lines[end].strip()}")
    assert problems == []


def test_each_property_is_followed_by_a_test_function() -> None:
    for path in property_files():
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if FEATURE.match(line):
                following = "\n".join(lines[index : index + 14])
                assert re.search(r"^def test_\w+", following, re.MULTILINE), f"{path.name}:{index + 1}"
