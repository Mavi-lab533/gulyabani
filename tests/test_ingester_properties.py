"""Property tests for ingester.py."""

from __future__ import annotations

import functools

import httpx
import pytest
from hypothesis import given, settings

from gulyabani.ingester import BlockedAddressError, select_versions
from tests.http_helpers import make_http
from tests.strategies import st_redirect_chain, st_semver_list


# Feature: core-detection-pipeline, Property 20: SSRF redirect rejection
@settings(max_examples=100)
@given(st_redirect_chain())
def test_redirect_chain_with_blocked_target_is_rejected(chain) -> None:
    hosts, overrides, blocked_index = chain

    def handler(request: httpx.Request) -> httpx.Response:
        here = request.url.host
        index = next(i for i, h in enumerate(hosts) if h.strip("[]") == here)
        if index + 1 < len(hosts):
            return httpx.Response(302, headers={"location": f"http://{hosts[index + 1]}/next"})
        return httpx.Response(200, content=b"done")

    http, recorder, _ = make_http(handler, resolver_overrides=overrides)
    with pytest.raises(BlockedAddressError):
        http.get(f"http://{hosts[0]}/start")
    # Only the hops before the blocked one were ever requested.
    assert len(recorder.urls) == blocked_index
    http.close()


def _reference_compare(a: str, b: str) -> int:
    """Independent semver 2.0.0 precedence comparison, written from the spec text."""

    def split(v: str) -> tuple[list[int], list[str]]:
        core, _, pre = v.partition("-")
        return [int(x) for x in core.split(".")], (pre.split(".") if pre else [])

    (core_a, pre_a), (core_b, pre_b) = split(a), split(b)
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    if not pre_a or not pre_b:
        return (len(pre_b) > 0) - (len(pre_a) > 0)  # no pre-release ranks higher
    for x, y in zip(pre_a, pre_b):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return -1 if int(x) < int(y) else 1
        if x.isdigit() != y.isdigit():
            return -1 if x.isdigit() else 1  # numeric identifiers rank lower
        return -1 if x < y else 1
    return (len(pre_a) > len(pre_b)) - (len(pre_a) < len(pre_b))


# Feature: core-detection-pipeline, Property 19: Semver version selection
@settings(max_examples=100)
@given(st_semver_list())
def test_target_is_highest_and_prior_second_highest(versions: list[str]) -> None:
    ordered = sorted(versions, key=functools.cmp_to_key(_reference_compare), reverse=True)
    target, prior = select_versions(versions)
    assert target == ordered[0]
    assert prior == (ordered[1] if len(ordered) > 1 else None)
