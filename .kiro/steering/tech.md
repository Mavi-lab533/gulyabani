---
inclusion: always
---

# Technical conventions

- Language: Python 3.12, dependencies managed with `uv` (`pyproject.toml`, `uv.lock`). Do not add or install packages without asking.
- CLI: Typer (`gulyabani/cli.py`). HTTP: FastAPI (`gulyabani/api.py`, `POST /scan`). Storage: SQLite with numbered migrations in `gulyabani/db/migrations/` (never edit an old migration; add a new one). Dashboard: lightweight HTML/CSS/JS with a dark Halloween theme.
- Local MCP server: `python -m gulyabani.mcp_server` (stdio, read-only tools, no network). See `docs/mcp-server.md`.
- Tests: pytest; Hypothesis for property-based tests. Every module gets tests before it is considered done. Tests never use the real network and never call a live AI model (`tests/conftest.py` blocks both). See `testing.md`.
- All AI calls go through ONE adapter module so the model provider can be swapped. Every AI response must match a strict JSON schema with length caps on free-text fields (prevents runaway repetition).
- Configuration and API keys only via environment variables; ship a `.env.example`, never commit real keys.
- Network calls: timeouts on every request, retries with backoff, public addresses only, follow redirects manually and re-check each hop.
- Keep functions small and typed. Prefer plain, readable code over clever code: the maintainer is a hobbyist.
- Code comments and docs in English.
- The `.kiro/` directory is part of the project and must never be added to `.gitignore`.
