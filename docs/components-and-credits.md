# Components and credits

This page lists what Gulyabani is built from, so a reader can tell the project's own work
from the parts it uses. Versions are pinned in `pyproject.toml` and locked in `uv.lock`.

## The project itself

Gulyabani is released under the MIT License (see `LICENSE`). Everything under `gulyabani/`,
`scripts/`, `tests/`, `docs/` and `.kiro/` was written for this project during Kiroween 2026.
How Kiro was used, and what it did not do, is in [kiro-usage-log.md](kiro-usage-log.md).

## Direct dependencies

Licenses below were read from each package's installed metadata on 2026-11-29. Packages
that these pull in are locked in `uv.lock` and are not listed one by one here.

| Package | Version | License | Used for |
| --- | --- | --- | --- |
| anthropic | 2.8.0 | Apache-2.0 | Client for the optional AI court provider. |
| openai | 3.50.0 | Apache-2.0 | Client for OpenAI-compatible AI court providers. |
| fastapi | 0.162.5 | MIT | The read-only web UI. |
| uvicorn | 0.54.0 | BSD-3-Clause | Serves the web UI on this computer only. |
| httpx | 0.28.1 | BSD-3-Clause | Reads the public Open VSX registry. |
| jsonschema | 4.26.0 | MIT | Checks the AI court's answers against a schema. |
| pydantic-settings | 2.16.2 | MIT | Reads settings from the environment. |
| rapidfuzz | 3.14.6 | MIT | Name similarity for Evil Twin checks. |
| typer | 0.29.1 | MIT | The command-line interface. |

Development only: pytest 9.2.0 (MIT) and hypothesis 6.170.15 (MPL-2.0).

## Outside services and data

- **Open VSX** (open-vsx.org): the public registry whose extensions are checked. Gulyabani
  reads its public listings and downloads extension archives to read them in memory.
  Extension code is never executed.
- **Open VSX malicious list:** used as hard proof when a scanned extension is on it.
- **AI court provider:** the AI step is optional and uses the provider and model set in the
  environment. Only public extension code is sent to it. Free-credit terms of a provider may
  allow it to use submitted content for product improvement; check the terms of the provider
  you configure.

## Tools used to build the project

- **Kiro:** specs, steering, hooks, an auditor agent and a skill (see the Kiro usage log).
- **Another AI assistant** was used for part of the code and test work. Where that happened
  in a way that matters, the Kiro usage log says so.

## Not yet listed

- Authorship and license of the artwork under `brand/` are not recorded on this page yet.
