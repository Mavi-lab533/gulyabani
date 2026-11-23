---
inclusion: always
---

# Testing

- Run the whole suite: `uv run pytest -q --no-header -p no:cacheprovider`. Run one file: `uv run pytest -q tests/test_cli.py`.
- Tests use synthetic, harmless data only. No real network, no live AI, no real malware (samples may only contact localhost).
- Audit tests live in `tests/audit/`, one file per audit claim (`test_audit_<id>_<topic>.py`). Each file's docstring states the claim and the code path.
- An `xfail` mark is never added to hide a bug or to make the suite green. The only allowed use is `@pytest.mark.xfail(strict=True, reason="<id>: claim not yet fixed")` for a reproduced, reported bug, and the mark is removed in the same change that fixes it.
- Never loosen an existing assertion to make a test pass. If behavior changes on purpose, change the assertion to the new exact value and say which test changed and why.
- Property tests carry the comment `# Feature: core-detection-pipeline, Property N` and `@settings(max_examples=100, ...)`.
