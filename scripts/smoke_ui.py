"""Smoke test of the web UI with a real server on 127.0.0.1 (web-ui task 11.4).

Run from the repository root:

    uv run python scripts/smoke_ui.py

What it does:
1. Creates a temporary folder with a new database and fills it with one extension card and one contract
   card. The cards are the synthetic test fixtures from `tests/web_ui/helpers.py` (harmless text only).
2. Starts `python -m gulyabani.cli serve` (Uvicorn) on 127.0.0.1 with a free port, as a subprocess.
3. Requests, with `urllib` only and with every proxy turned off: `/ui`, one extension page, one contract
   page, a missing page, the CSS file and the JS file.
4. Checks the status codes, the four security headers on every response (404 included), that no `<script>`
   element has inline content, and that no `http://` or `https://` address in a body points anywhere
   other than 127.0.0.1.
5. Stops the server, checks it stopped within the time limit, and deletes the temporary folder.

It talks only to 127.0.0.1. It never runs extension code. Exit code 0 when every check passed, 1 otherwise.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST = "127.0.0.1"
START_TIMEOUT_S = 30.0
STOP_TIMEOUT_S = 15.0
REQUEST_TIMEOUT_S = 10.0
STOPPED_MARKER = "Finished server process"

EXPECTED_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
URL_PATTERN = re.compile(r"https?://([^/\s'\"<>):]*)", re.IGNORECASE)
SCRIPT_PATTERN = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
FIXTURE_QUOTE = "fetch('http://127.0.0.1:8080/beacon')"  # test fixture text; only names 127.0.0.1


@dataclass
class Reply:
    path: str
    status: int
    headers: dict[str, str]
    body: str


@dataclass
class Report:
    lines: list[str] = field(default_factory=list)
    failures: int = 0

    def check(self, ok: bool, text: str) -> None:
        self.lines.append(("PASS " if ok else "FAIL ") + text)
        if not ok:
            self.failures += 1


def free_port() -> int:
    """A port on 127.0.0.1 that nothing listens on right now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def header_problems(headers: dict[str, str]) -> list[str]:
    """Each missing or wrong security header, by name. Empty when all four are present and exact."""
    lowered = {name.lower(): value for name, value in headers.items()}
    problems = []
    for name, value in EXPECTED_HEADERS.items():
        got = lowered.get(name.lower())
        if got is None:
            problems.append(f"{name} missing")
        elif got != value:
            problems.append(f"{name} has an unexpected value")
    return problems


def inline_scripts(body: str) -> list[str]:
    """The content of every <script> element that has non-blank text inside it."""
    return [content for content in SCRIPT_PATTERN.findall(body) if content.strip()]


def outside_urls(body: str) -> list[str]:
    """Every http:// or https:// address in the text whose host is not exactly 127.0.0.1."""
    return [match.group(0) for match in URL_PATTERN.finditer(body) if match.group(1) != HOST]


def no_proxy_opener() -> urllib.request.OpenerDirector:
    """An opener that ignores proxy settings, so every request goes straight to 127.0.0.1."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(opener: urllib.request.OpenerDirector, port: int, path: str) -> Reply:
    url = f"http://{HOST}:{port}{path}"
    try:
        with opener.open(url, timeout=REQUEST_TIMEOUT_S) as response:
            return Reply(path, response.status, dict(response.headers.items()), response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        return Reply(path, error.code, dict(error.headers.items()), body)


def fill_database(db_path: Path) -> tuple[int, int]:
    """Store one extension and one contract fixture card. Returns (extension row id, contract row id)."""
    sys.path.insert(0, str(ROOT))
    from gulyabani import store
    from gulyabani.contract_gate import Verdict as GateVerdict
    from gulyabani.db import open_db, run_migrations
    from tests.web_ui.helpers import contract_card, extension_card, save_extension

    conn = open_db(str(db_path))
    try:
        run_migrations(conn)
        save_extension(conn, extension_card(quote=FIXTURE_QUOTE))
        contract_id = store.save_contract_card(conn, contract_card(GateVerdict.FINDINGS), None)
        conn.commit()
        extension_id = store.list_scan_rows(conn, 1)[0].id
    finally:
        conn.close()
    return extension_id, contract_id


def start_server(port: int, db_path: Path, log_path: Path) -> subprocess.Popen[bytes]:
    env = dict(os.environ, DATABASE_PATH=str(db_path), PYTHONIOENCODING="utf-8")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    log = log_path.open("wb")
    try:
        return subprocess.Popen(
            [sys.executable, "-m", "gulyabani.cli", "serve", "--host", HOST, "--port", str(port)],
            cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
        )
    finally:
        log.close()


def wait_until_up(proc: subprocess.Popen[bytes], opener: urllib.request.OpenerDirector, port: int) -> bool:
    deadline = time.monotonic() + START_TIMEOUT_S
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            fetch(opener, port, "/ui")
            return True
        except OSError:
            time.sleep(0.25)
    return False


def stop_server(proc: subprocess.Popen[bytes]) -> bool:
    """Ask the server to shut down (Ctrl+Break on Windows, SIGINT elsewhere). True when it exits in time."""
    if proc.poll() is not None:
        return False
    if sys.platform == "win32":
        proc.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=STOP_TIMEOUT_S)
        return True
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=STOP_TIMEOUT_S)
        return False


def check_reply(report: Report, reply: Reply, expected_status: int, html: bool) -> None:
    report.check(reply.status == expected_status, f"{reply.path}: status {reply.status} (expected {expected_status})")
    problems = header_problems(reply.headers)
    report.check(not problems, f"{reply.path}: security headers" + (f" ({'; '.join(problems)})" if problems else ""))
    if html:
        report.check(not inline_scripts(reply.body), f"{reply.path}: no <script> with inline content")
    urls = outside_urls(reply.body)
    report.check(not urls, f"{reply.path}: no address outside {HOST}" + (f" (found {urls[:3]})" if urls else ""))


def run(report: Report) -> None:
    work = Path(tempfile.mkdtemp(prefix="gulyabani-smoke-"))
    proc: subprocess.Popen[bytes] | None = None
    log_path = work / "server.log"
    try:
        db_path = work / "smoke.db"
        extension_id, contract_id = fill_database(db_path)
        report.lines.append(f"INFO temporary database with extension row {extension_id} and contract row {contract_id}")
        port = free_port()
        opener = no_proxy_opener()
        proc = start_server(port, db_path, log_path)
        up = wait_until_up(proc, opener, port)
        report.check(up, f"server answered on {HOST}:{port}")
        if up:
            pages = [
                ("/ui", 200, True),
                (f"/ui/extension/{extension_id}", 200, True),
                (f"/ui/contract/{contract_id}", 200, True),
                ("/ui/extension/999999", 404, True),
                ("/ui/static/ui.css", 200, False),
                ("/ui/static/ui.js", 200, False),
            ]
            for path, status, html in pages:
                check_reply(report, fetch(opener, port, path), status, html)
        stopped = stop_server(proc)
        server_log = log_path.read_text(encoding="utf-8", errors="replace")
        report.check(stopped, f"server process exited within {STOP_TIMEOUT_S:.0f} s (exit code {proc.returncode})")
        report.check(STOPPED_MARKER in server_log, f"server log says '{STOPPED_MARKER}'")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=STOP_TIMEOUT_S)
        shutil.rmtree(work, ignore_errors=True)
        report.check(not work.exists(), "temporary folder deleted")


def main() -> int:
    report = Report()
    run(report)
    for line in report.lines:
        print(line)
    print(f"{report.failures} check(s) failed" if report.failures else "all checks passed")
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
