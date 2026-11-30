"""The two Power skills are also shipped as project skills in `.kiro/skills/`, so they work without installing the Power.

The two copies must stay identical, and each skill's name must match its folder (Kiro finds a skill by folder).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ("scan-before-install", "read-x-ray-card")


@pytest.mark.parametrize("name", SKILLS)
def test_the_project_copy_is_identical_to_the_power_skill(name: str) -> None:
    power = (ROOT / "power" / "gulyabani" / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    project = (ROOT / ".kiro" / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    assert project == power


@pytest.mark.parametrize("name", SKILLS)
def test_the_skill_name_matches_its_folder_and_it_has_a_description(name: str) -> None:
    text = (ROOT / ".kiro" / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    header = re.match(r"---\n(.*?)\n---\n", text, re.S)
    assert header is not None
    assert f"name: {name}\n" in header.group(1) + "\n"
    assert re.search(r"^description: \S", header.group(1), re.M)
