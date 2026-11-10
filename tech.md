---
inclusion: always
---

# Technical conventions

- Language: Python 3.12, dependencies managed with `uv` (`pyproject.toml`, `uv.lock`).
- Backend: FastAPI. Storage: SQLite. Dashboard: lightweight HTML/CSS/JS with a dark Halloween theme.
- Tests: pytest; Hypothesis for property-based tests. Every module gets tests before it is considered done.
- All AI calls go through ONE adapter module so the model provider can be swapped. Every AI response must match a strict JSON schema with length caps on free-text fields (prevents runaway repetition).
- Configuration and API keys only via environment variables; ship a `.env.example`, never commit real keys.
- Network calls: timeouts on every request, retries with backoff, public addresses only, follow redirects manually and re-check each hop.
- Keep functions small and typed. Prefer plain, readable code over clever code: the maintainer is a hobbyist.
- Code comments and docs in English.
- The `.kiro/` directory is part of the project and must never be added to `.gitignore`.
