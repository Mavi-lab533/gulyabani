"""Court prompt texts.

Every prompt text that is sent to an AI model lives in a `.txt` file in this folder,
never in a code string. `load_prompt("name")` returns the text of `name.txt`.
"""

from __future__ import annotations

from importlib.resources import files


def load_prompt(name: str) -> str:
    """The text of `gulyabani/court/prompts/<name>.txt`, without leading or trailing blank space."""
    return files(__package__).joinpath(f"{name}.txt").read_text(encoding="utf-8").strip()
