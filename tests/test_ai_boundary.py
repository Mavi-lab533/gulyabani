"""Only `ai_adapter.py` may import an LLM library, and no test may reach a real AI (task 13.8)."""

from __future__ import annotations

import ast
from pathlib import Path

from gulyabani import ai_adapter

ROOT = Path(__file__).parent.parent
SDKS = {"openai", "anthropic"}  # the pinned LLM SDKs in pyproject.toml
ALLOWED = Path("gulyabani") / "ai_adapter.py"


def sdk_uses(path: Path) -> list[str]:
    """LLM SDK imports in a module: `import x`, `from x import y` and `import_module("x")`."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [a.name.split(".")[0] for a in node.names if a.name.split(".")[0] in SDKS]
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in SDKS:
            found.append(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            if name in ("import_module", "__import__") and str(node.args[0].value).split(".")[0] in SDKS:
                found.append(str(node.args[0].value))
    return found


def test_only_the_adapter_imports_llm_libraries() -> None:
    offenders = {
        str(path.relative_to(ROOT)): uses
        for path in sorted((ROOT / "gulyabani").rglob("*.py"))
        if (uses := sdk_uses(path)) and path.relative_to(ROOT) != ALLOWED
    }
    assert offenders == {}
    assert sdk_uses(ROOT / ALLOWED)  # the adapter really is where they live


def test_pyproject_pins_the_sdks_this_test_knows_about() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for sdk in SDKS:
        assert f'"{sdk}==' in text


def test_no_test_imports_an_llm_library() -> None:
    offenders = {
        str(path.relative_to(ROOT)): uses
        for path in sorted((ROOT / "tests").rglob("*.py"))
        if (uses := sdk_uses(path))
    }
    assert offenders == {}


def test_the_real_provider_wrappers_are_replaced_by_failing_stubs_during_tests() -> None:
    for name, factory in ai_adapter.DEFAULT_PROVIDERS.items():
        try:
            factory(None)  # type: ignore[arg-type]
        except AssertionError as exc:
            assert name in str(exc)
        else:  # pragma: no cover - would mean a real provider is reachable
            raise AssertionError(f"The '{name}' provider is not blocked in tests.")


def test_the_adapter_does_not_import_random() -> None:
    tree = ast.parse((ROOT / ALLOWED).read_text(encoding="utf-8"))
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert "random" not in imported and "secrets" in imported
