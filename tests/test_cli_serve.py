"""Tests for `gulyabani serve` (web-ui task 11.2).

Claim: the command listens only on a loopback address. Any other host is refused with exit code 2
and a message that says the UI is for local use only. Code path: `gulyabani/cli.py`
(`is_loopback_host`, `check_serve_host`, `serve`).

These tests never start a real server: `uvicorn.run` is replaced with a recorder.
"""

from __future__ import annotations

from typing import Any

import pytest
import typer
import uvicorn
from typer.testing import CliRunner

from gulyabani import cli

runner = CliRunner()
LOOPBACK = ["127.0.0.1", "::1", "localhost"]
REFUSED = ["0.0.0.0", "192.168.1.20", "10.0.0.5", "", "example.com", "::", "127.0.0.2", "LOCALHOST "]


@pytest.fixture
def fake_run(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace uvicorn.run so no server is ever started; record each call."""
    calls: list[dict[str, Any]] = []

    def record(app: str, **kwargs: Any) -> None:
        calls.append({"app": app, **kwargs})

    monkeypatch.setattr(uvicorn, "run", record)
    return calls


@pytest.mark.parametrize("host", LOOPBACK)
def test_loopback_hosts_are_accepted(host: str) -> None:
    assert cli.is_loopback_host(host)
    cli.check_serve_host(host)  # does not raise


@pytest.mark.parametrize("host", REFUSED)
def test_other_hosts_are_refused_by_the_check(host: str) -> None:
    assert not cli.is_loopback_host(host)
    with pytest.raises(typer.Exit) as raised:
        cli.check_serve_host(host)
    assert raised.value.exit_code == 2


@pytest.mark.parametrize("host", REFUSED)
def test_serve_refuses_other_hosts_with_exit_code_2(host: str, fake_run: list[dict[str, Any]]) -> None:
    result = runner.invoke(cli.app, ["serve", "--host", host])
    assert result.exit_code == 2
    assert "local" in result.output
    assert "no login" in result.output
    assert fake_run == []


def test_serve_defaults_start_the_api_app_on_127_0_0_1_port_8000(fake_run: list[dict[str, Any]]) -> None:
    result = runner.invoke(cli.app, ["serve"])
    assert result.exit_code == 0
    assert fake_run == [{"app": "gulyabani.api:app", "host": "127.0.0.1", "port": 8000}]


@pytest.mark.parametrize("host", LOOPBACK)
def test_serve_passes_loopback_host_and_port(host: str, fake_run: list[dict[str, Any]]) -> None:
    result = runner.invoke(cli.app, ["serve", "--host", host, "--port", "8123"])
    assert result.exit_code == 0
    assert fake_run == [{"app": "gulyabani.api:app", "host": host, "port": 8123}]


def test_serve_is_listed_in_the_cli_help() -> None:
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    assert "serve" in result.output
