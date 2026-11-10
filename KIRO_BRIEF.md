# Gulyabani — Project Brief for Kiro

> This brief describes the whole project. Each feature group below becomes its own Kiro spec, built in the order given in "Spec roadmap".

## One-line pitch
Gulyabani is a ghoul that guards your AI code editor. It catches malicious, impersonating ("evil twin") and compromised ("possessed") extensions on Open VSX — the registry used by Kiro, Cursor, VSCodium and other VS Code–compatible editors — and explains every verdict in plain language with line-level evidence.

## The problem (real, 2026)
- Open VSX keeps getting hit by malicious extensions (GlassWorm campaigns, the 77-extension "evil twin" campaign of July–Aug 2026, trojanized theme clones).
- Open VSX now runs pre-publish scanning, but the hardest cases slip through:
  1. **Possession**: a trusted, years-old extension suddenly ships a malicious update (stolen publisher token / compromised account).
  2. **Evil twins**: an unrelated account republishes a real extension's name, namespace and description with a low version number.
  3. **AI-era attacks**: hidden instructions inside extensions or MCP configs aimed at the AI agent in the editor.
- Existing scanners speak to security experts. Ordinary developers and hobbyists get no clear answer to "is this extension safe, and why?"

## Who it is for
Hobbyist and professional developers using Kiro or any Open VSX–based editor, and small teams without a security department.

## Core principles
1. **AI interprets, code decides.** The Judge is deterministic code. Every verdict must cite lines that exist in the evidence bundle.
2. **Never execute extension code** outside an isolated cloud sandbox.
3. **Honest measurement.** Every number is reproducible by a script; misses are reported as clearly as catches.
4. **Gulyabani warns; the user decides.** A "malicious" verdict proves the code has the *capability* to cause harm, line by line — not that it has harmed anyone.
5. **Gulyabani can say "I don't know."** Oversized, binary-only or unreadable extensions are reported as "cannot judge", never as clean.

## Architecture (funnel: cheap first, expensive last)
Inputs: Open VSX API, VS Code Marketplace + GitHub (identity), the user's installed extensions and `mcp.json`.
Stage 1 (no AI): identity check, version-diff fingerprint, static rules, campaign memory, Open VSX malicious list.
Stage 2 (AI court, only when needed): evidence bundle built by code tools → Hunter → Gulyabani (devil's advocate) → deterministic Judge.
Outputs: X-Ray Card, Haunted House dashboard, Kiro hook, Autopsy reports, measurements.
(Full rules for Stage 1 and Stage 2 are in `.kiro/specs/core-detection-pipeline/requirements.md`.)

## Spec roadmap (build in this order)

### MUST — the winning core
1. **core-detection-pipeline** (spec exists): Stage 1 + Court + X-Ray Card + CLI `gulyabani scan`, `--no-ai` mode.
2. **x-ray-card-v2**: every claim labelled **Proven** (cited line), **Measured** (e.g. fingerprint divergence 62%), or **Estimated** (AI interpretation). Card footer "Who decided": which model spoke, latency, which citations were verified or rejected, and the Judge's arithmetic (e.g. "Hunter 6.0 vs Gulyabani 1.2 → malicious, 83%"). Self-check loop: if more than half of an agent's citations are rejected, ask that agent once more and show both attempts.
3. **ghosts-in-your-house**: one command / button scans all installed extensions in Kiro, VS Code and Cursor on the user's machine and produces a report.
4. **haunt-mode (demo without keys)**: recorded court debates replayed for demo extensions; every screen shows a **LIVE / RECORDED** badge. A harmless demo "villain" extension (localhost only) and a harmless evil-twin and possessed-version example ship with the repo.
5. **measurement + reproduce**: a test set built from publicly reported malicious Open VSX extensions (identifiers only — no malware in the repo) plus popular clean extensions. The test-set hash is committed (and timestamped) **before** results are produced. `scripts/reproduce.py` lets anyone recompute every README number in about 5 minutes with no API key, using stored Stage 1 features and recorded court transcripts (the Judge is deterministic, so results replay exactly). Report catches, misses with causes, false positives, and lead time vs Open VSX removal.
6. **sourced rule library**: every static rule file names the real attack that inspired it, with a link to the public report.

### SHOULD — what makes judges remember it
7. **haunted-house-dashboard**: web UI, dark Halloween theme. Each extension is a house: clean = warm light, suspicious = flickering, malicious = ghost, cannot-judge = boarded up. Live progress while scanning ("Identity ✓ → Version diff: possession found! → Court is gathering…"). Evil twin shown side by side with the real extension. Possession timeline across versions. "Suspicious waiting room" for items needing human review. One-click "Haunted House tour" scanning the bundled demo extensions.
8. **kiro-guard-hook**: Kiro agent hook — scan before trusting a new extension or MCP server; hold versions published less than 24 hours ago.
9. **exorcism-check**: when a flagged extension publishes a new version claiming a fix, rescan: "Ghost removed ✅" or "Ghost still inside 👹" (also catches payloads that were only re-hidden).
10. **honest comparison**: run the same test set through existing open-source scanners (e.g. Trail of Bits vsix-audit, DataDog GuardDog) and publish the comparison, including where they beat us.
11. **live deployment**: public demo site (e.g. fly.dev) with the Haunted House tour; no login.

### COULD — bonus if time allows (night shifts)
12. **trick-the-ghoul game**: users assemble a fake "malicious" extension from a fixed set of harmless, validated building blocks (obfuscation styles, encodings, file splitting; the only behaviour is a localhost beacon). No free-form code, nothing executed. If Gulyabani misses it, the variant is added to the test set automatically.
13. **gulyabani-doctor**: inject harmless known patterns into clean extensions via the same building blocks and measure the detection rate.
14. **voice of Gulyabani**: pre-recorded, open-source TTS narration of verdicts (no runtime TTS cost).
15. **autopsy-book**: downloadable PDF autopsy report per confirmed malicious extension, archived in the Graveyard with a verifiable timestamp.
16. **ai-agent-injection-scan**: scan `mcp.json`, steering and rules files for hidden instructions and invisible characters aimed at the editor's AI agent.
17. **local model** option in the AI adapter (code never leaves your computer); **Trap House** isolated cloud sandbox with honey-token credentials.

## Tech stack (proposal — Kiro may refine)
- Python 3.12 with `uv`; FastAPI backend; lightweight HTML/CSS/JS dashboard with a dark Halloween theme.
- SQLite for storage.
- One AI adapter module; strict JSON schemas with length caps.
- Custom MCP server exposing Open VSX lookups to Kiro.
- Tests: pytest + Hypothesis property-based tests.

## Kiro features to use (judges score this)
Specs for every feature; steering files with non-negotiable rules; agent hooks (tests on save, scan on new extension/MCP server, regenerate X-Ray cards); our own Open VSX MCP server; property-based tests for the Judge; Hunter and Gulyabani as Kiro custom agents during development; Kiro CLI for at least one automated task. The README includes a "What Kiro built" table: which parts came from which spec, what each hook automates, what is AI at runtime and what is plain code.

## Presentation (judges score this equally)
- README first screen: one-line pitch, 30-second summary, demo video link, short GIF of the golden path.
- "Judge path": a 5-minute step-by-step guide with the expected result after each step.
- "What to look for while it runs": LIVE/RECORDED badge, "Who decided" footer, model call log.
- Docs grouped by audience: judges, developers, security researchers.
- Demo video under 3 minutes.

## Hard rules
- No real malware in the repository — only identifiers, hashes and rebuild scripts. Demo samples must be harmless and may only contact localhost.
- Extension code is never executed outside an isolated sandbox.
- All repository content, UI, README and video in English.
- Open source license (MIT). `.kiro/` committed, never in `.gitignore`.

## Deadline
Submission: Dec 4, 2026, 2:00 pm PT. Internal target: Dec 3.
