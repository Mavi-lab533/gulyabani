"""Tests for the helpers of `scripts/smoke_ui.py` (web-ui task 11.4).

Claim: the smoke script imports and its checks find missing headers, inline scripts and outside
addresses. Code path: `scripts/smoke_ui.py`. These tests never start a server and make no request.
"""

from __future__ import annotations

from scripts import smoke_ui


def test_all_four_headers_present_is_no_problem() -> None:
    assert smoke_ui.header_problems(dict(smoke_ui.EXPECTED_HEADERS)) == []


def test_header_names_are_matched_without_case() -> None:
    lowered = {name.lower(): value for name, value in smoke_ui.EXPECTED_HEADERS.items()}
    assert smoke_ui.header_problems(lowered) == []


def test_missing_and_wrong_headers_are_named() -> None:
    headers = dict(smoke_ui.EXPECTED_HEADERS)
    del headers["Referrer-Policy"]
    headers["Cache-Control"] = "max-age=60"
    assert smoke_ui.header_problems(headers) == [
        "Referrer-Policy missing", "Cache-Control has an unexpected value",
    ]


def test_inline_script_is_found_and_external_script_is_not() -> None:
    body = '<script src="/ui/static/ui.js"></script><script>alert(1)</script><SCRIPT type="x">  </SCRIPT>'
    assert smoke_ui.inline_scripts(body) == ["alert(1)"]


def test_only_127_0_0_1_addresses_are_allowed() -> None:
    body = (
        "a http://127.0.0.1:8000/ui b https://127.0.0.1/x c http://localhost:1/ d https://example.com/e "
        "f HTTP://0.0.0.0/ g http://127.0.0.1.example.com/"
    )
    assert smoke_ui.outside_urls(body) == [
        "http://localhost", "https://example.com", "HTTP://0.0.0.0", "http://127.0.0.1.example.com",
    ]


def test_report_counts_failures() -> None:
    report = smoke_ui.Report()
    report.check(True, "one")
    report.check(False, "two")
    assert report.lines == ["PASS one", "FAIL two"]
    assert report.failures == 1


def test_fixture_quote_names_only_127_0_0_1() -> None:
    assert smoke_ui.outside_urls(smoke_ui.FIXTURE_QUOTE) == []
