"""Checks for the Gulyabani Power package in power/gulyabani/ (Agent Plugins format).

The package is built in the repository only. These tests read files and never
install, import or run anything.
"""

import json
import re
from pathlib import Path

import pytest

POWER_DIR = Path(__file__).resolve().parent.parent / "power" / "gulyabani"
KEBAB_CASE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
PLUGIN_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
EXPECTED_KEYWORDS = [
    "extension",
    "vsix",
    "open-vsx",
    "malware",
    "supply-chain",
    "solidity",
    "smart-contract",
    "security",
    "audit",
]
PLACEHOLDER = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")
SECRET_LOOKING = re.compile(
    r"(sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,}|AKIA[A-Z0-9]{8,}|[A-Za-z0-9+/=_-]{32,})"
)


def _load(name: str) -> dict:
    return json.loads((POWER_DIR / name).read_text(encoding="utf-8"))


def _skill_dirs() -> list[Path]:
    return sorted(p for p in (POWER_DIR / "skills").iterdir() if p.is_dir())


def _frontmatter(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines and lines[0] == "---", f"{path} has no frontmatter"
    end = lines.index("---", 1)
    fields = {}
    for line in lines[1:end]:
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    return fields


def _all_files() -> list[Path]:
    return sorted(p for p in POWER_DIR.rglob("*") if p.is_file())


def test_plugin_json_has_the_required_fields():
    plugin = _load("plugin.json")
    assert plugin["$schema"] == PLUGIN_SCHEMA
    assert plugin["version"] == "1.0.0"
    assert isinstance(plugin["description"], str) and plugin["description"].strip()
    assert isinstance(plugin["author"], dict) and plugin["author"]["name"].strip()
    assert plugin["keywords"] == EXPECTED_KEYWORDS


def test_plugin_name_is_gulyabani_in_kebab_case():
    name = _load("plugin.json")["name"]
    assert name == "gulyabani"
    assert KEBAB_CASE.match(name)


def test_the_license_field_matches_the_repository_license_file():
    license_text = (POWER_DIR.parent.parent / "LICENSE").read_text(encoding="utf-8")
    assert license_text.startswith("MIT License")
    assert _load("plugin.json")["license"] == "MIT"


def test_skills_folder_has_the_two_skills():
    assert [p.name for p in _skill_dirs()] == ["read-x-ray-card", "scan-before-install"]


@pytest.mark.parametrize("folder", _skill_dirs(), ids=lambda p: p.name)
def test_every_skill_has_a_skill_md_whose_name_matches_its_folder(folder: Path):
    skill_file = folder / "SKILL.md"
    assert skill_file.is_file()
    fields = _frontmatter(skill_file)
    assert fields["name"] == folder.name
    assert KEBAB_CASE.match(fields["name"])
    assert fields["description"]
    assert "\n" not in fields["description"]


CONSOLE_SCRIPT = "gulyabani-mcp"
REPO_URL = re.compile(r"^git\+https://github\.com/Mavi-lab533/gulyabani(\.git)?(@[^/\s]+)?$")


def test_mcp_json_starts_the_server_with_uvx_from_this_repository():
    mcp = _load("mcp.json")
    assert mcp["$schema"] == MCP_SCHEMA
    assert list(mcp["mcpServers"]) == ["gulyabani"]
    server = mcp["mcpServers"]["gulyabani"]
    assert server["type"] == "stdio"
    assert server["command"] == "uvx"
    args = server["args"]
    assert args[0] == "--from"
    assert REPO_URL.match(args[1]), f"not a git+https URL of this repository: {args[1]!r}"
    assert args[2:] == [CONSOLE_SCRIPT]


def test_the_console_script_exists_and_points_to_a_real_function():
    import importlib
    import tomllib

    root = POWER_DIR.parent.parent
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    target = pyproject["project"]["scripts"][CONSOLE_SCRIPT]
    module_name, _, function_name = target.partition(":")
    assert module_name and function_name
    function = getattr(importlib.import_module(module_name), function_name)
    assert callable(function)


def _string_values(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _string_values(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _string_values(item)


def test_mcp_json_has_no_literal_secret_looking_value():
    server = _load("mcp.json")["mcpServers"]["gulyabani"]
    for env_value in server.get("env", {}).values():
        assert PLACEHOLDER.match(env_value), "env values must be ${VARIABLE} placeholders"
    for text in _string_values(server):
        assert not SECRET_LOOKING.search(text), f"secret-looking value: {text!r}"


def test_the_power_folder_has_files_to_check():
    names = {p.relative_to(POWER_DIR).as_posix() for p in _all_files()}
    assert {"plugin.json", "mcp.json"} <= names


@pytest.mark.parametrize("path", _all_files(), ids=lambda p: p.relative_to(POWER_DIR).as_posix())
def test_no_file_uses_a_percentage_claim_or_an_absolute_word(path: Path):
    text = path.read_text(encoding="utf-8")
    assert "100%" not in text
    assert not re.search(r"\bproves\b", text, re.IGNORECASE)
    assert "guaranteed safe" not in text.lower()
