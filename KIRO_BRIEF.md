# Gulyabani — Project Brief for Kiro

> This brief describes the whole project. Each feature group below becomes its own Kiro spec, built in the order given in "Spec roadmap".

## One-line pitch
Gulyabani is a ghoul that guards your AI code editor. It catches malicious, impersonating ("evil twin") and compromised ("possessed") extensions on Open VSX — the registry used by Kiro, Cursor, VSCodium and other VS Code–compatible editors — and explains every verdict in plain language with line-level evidence.

## The idea
An extension's listing says one thing and its code can do another. Gulyabani opens the box and compares the label with the contents, and never runs the code. It is built so that non-experts can trust what they install. One line to remember: Read before you install.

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
1. **AI interprets, code decides.** The Judge is deterministic code. Every verdict must cite lines that exist in the GulyabaniGrimoire.
2. **Never execute extension code** outside an isolated cloud sandbox.
3. **Honest measurement.** Every number is reproducible by a script; misses are reported as clearly as catches.
4. **Gulyabani warns; the user decides.** A "malicious" verdict proves the code has the *capability* to cause harm, line by line — not that it has harmed anyone.
5. **Gulyabani can say "I don't know."** Oversized, binary-only or unreadable extensions are reported as "cannot judge", never as clean.

## Architecture (funnel: cheap first, expensive last)
Inputs: Open VSX API, VS Code Marketplace + GitHub (identity), the user's installed extensions and `mcp.json`.
Stage 1 (no AI): identity check, version-diff fingerprint, static rules, campaign memory, Open VSX malicious list.
Stage 2 (AI court, only when needed): GulyabaniGrimoire built by code tools → Hunter → Gulyabani (devil's advocate) → deterministic Judge.
Outputs: X-Ray Card, Haunted House dashboard, Kiro hook, Autopsy reports, measurements.
(Full rules for Stage 1 and Stage 2 are in `.kiro/specs/core-detection-pipeline/requirements.md`.)

## Evidence before polish (priority rule, added Nov 11)
A security tool is judged by what it has actually caught, how early, and how honestly it reports what it missed. A beautiful interface on top of no results loses to a plain page full of measured ones. So the order below is: engine, then proof, then a live record, then the interface. The interface and video are built last, on real numbers.

Schedule targets (submission Dec 4, internal Dec 3):
- Core pipeline working end to end as early as possible, so the live watch can run for **at least 14 days** before submission. Every day the watch does not run is evidence we cannot get back.
- Retrospective measurement finished before any README number is written.
- Interface, video and README results in the final week.

Engineering bar: tests run in GitHub Actions on every push (CI badge in the README); every module has unit tests and the design's properties as Hypothesis tests; a short `docs/what-it-does-not-cover.md` states the limits plainly.

## Spec roadmap (build in this order)

### MUST — the winning core
1. **core-detection-pipeline** (spec exists): Stage 1 + Court + X-Ray Card + CLI `gulyabani scan`, `--no-ai` mode.
2. **measurement + reproduce** (moved up): a test set built from publicly reported malicious Open VSX extensions (identifiers only — no malware in the repo) plus popular clean extensions. The test-set hash is committed (and timestamped) **before** results are produced. `scripts/reproduce.py` lets anyone recompute every README number in about 5 minutes with no API key, using stored Stage 1 features and recorded court transcripts (the Judge is deterministic, so results replay exactly). Report catches, misses with causes, false positives, and lead time vs Open VSX removal. Includes a **retrospective lead-time study**: the public git history of the Open VSX malicious list gives the date each extension was listed. For every listed extension whose archives are still retrievable, scan the versions that were public *before* that date and report how many days earlier Gulyabani would have flagged it, and which ones it would have missed and why. This needs no new attack to happen and is the first real evidence the project produces.
3. **live-watch**: a scheduled job that reads every new extension version published on Open VSX (the volume is small enough to read all of it), runs the pipeline, and keeps a public record. A plain live page shows: versions read, archives scanned, sent to court, verdict counts, median time from publication to flag, confirmed catches, and a **"What we missed"** table (each new entry on the official malicious list is checked against our own log every hour; misses are listed with what the watch saw). Rules: a detection is named publicly only after independent confirmation (official list, takedown or advisory); before that, only a salted hash of `(extension, version, flag time)` is committed to a public ledger repository so the flag time can be proven later. Unconfirmed strong findings are reported privately to Open VSX. Outages and mistakes of the watch are logged and published.
4. **live deployment** (moved up from SHOULD): public site, no login. Type any extension and watch the steps arrive; three one-click examples (clean, evil twin, possessed); paste a list of installed extensions to scan them all.
5. **x-ray-card-v2**: every claim labelled **Proven** (cited line), **Measured** (e.g. fingerprint divergence 62%), or **Estimated** (AI interpretation). Card footer "Who decided": which model spoke, latency, which citations were verified or rejected, and the Judge's arithmetic (e.g. "Hunter 6.0 vs Gulyabani 1.2 → malicious, 83%"). Self-check loop: if more than half of an agent's citations are rejected, ask that agent once more and show both attempts.
6. **ghosts-in-your-house**: one command / button scans all installed extensions in Kiro, VS Code and Cursor on the user's machine and produces a report. On the web, the same check accepts a pasted extension list.
7. **haunt-mode (demo without keys)**: recorded court debates replayed for demo extensions; every screen shows a **LIVE / RECORDED** badge. A harmless demo "villain" extension (localhost only) and a harmless evil-twin and possessed-version example ship with the repo.
8. **sourced rule library**: every static rule file names the real attack that inspired it, with a link to the public report.

### SHOULD — what makes judges remember it
9. **haunted-house-dashboard**: the full web UI, built to `.kiro/steering/design-system.md` (calm, minimal, one accent; the Halloween theme is a whisper, not a costume). Scan result page in this order: verdict and one plain sentence; **the label and the contents** side by side (what the extension says about itself vs what its code does); evidence lines; the court transcript (Hunter, Gulyabani, the Judge's arithmetic); possession timeline across versions. Live progress while scanning, with each stage and each agent's argument appearing as it happens. Evil twin shown side by side with the real extension. Tap any technical term for a plain-language explanation. "Waiting room" for items needing human review.
10. **kiro-guard-hook**: Kiro agent hook — scan before trusting a new extension or MCP server; hold versions published less than 24 hours ago.
11. **exorcism-check**: when a flagged extension publishes a new version claiming a fix, rescan: "Ghost removed ✅" or "Ghost still inside 👹" (also catches payloads that were only re-hidden).
12. **honest comparison**: run the same test set through existing open-source scanners (e.g. Trail of Bits vsix-audit, DataDog GuardDog) and publish the comparison, including where they beat us.

### COULD — bonus if time allows (night shifts)
13. **trick-the-ghoul game**: users assemble a fake "malicious" extension from a fixed set of harmless, validated building blocks (obfuscation styles, encodings, file splitting; the only behaviour is a localhost beacon). No free-form code, nothing executed. If Gulyabani misses it, the variant is added to the test set automatically.
14. **gulyabani-doctor**: inject harmless known patterns into clean extensions via the same building blocks and measure the detection rate.
15. **voice of Gulyabani**: pre-recorded, open-source TTS narration of verdicts (no runtime TTS cost).
16. **autopsy-book**: downloadable PDF autopsy report per confirmed malicious extension, archived in the Graveyard with a verifiable timestamp.
17. **ai-agent-injection-scan**: scan `mcp.json`, steering and rules files for hidden instructions and invisible characters aimed at the editor's AI agent.
18. **local model** option in the AI adapter (code never leaves your computer); **Trap House** isolated cloud sandbox with honey-token credentials.

## Tech stack (proposal — Kiro may refine)
- Python 3.12 with `uv`; FastAPI backend; lightweight HTML/CSS/JS dashboard following `.kiro/steering/design-system.md`.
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
- Demo video under 3 minutes, built around one line: Read before you install.

## Hard rules
- No real malware in the repository — only identifiers, hashes and rebuild scripts. Demo samples must be harmless and may only contact localhost.
- Extension code is never executed outside an isolated sandbox.
- All repository content, UI, README and video in English.
- Open source license (MIT). `.kiro/` committed, never in `.gitignore`.

## Deadline
Submission: Dec 4, 2026, 2:00 pm PT. Internal target: Dec 3.

## Quality standards (non-negotiable)

- For known-malicious extensions in scope, never report "clean" when uncertain; prefer "suspicious".
- Every finding must cite file and line evidence.
- No hidden gaps: every known limitation must be listed in the docs, never concealed.
- Quality gate before any README results, video or submission: measure on disjoint dev and test sets, report Wilson confidence intervals, list every miss and every false alarm.
- Never execute extension code; read archives as text only. Tests use no network (MockTransport/ReplayAdapter).
- Python 3.12 with uv. One AI adapter only (ai_adapter.py).
- Work one task at a time and stop at every checkpoint. Do not run git commit or git push.
- Credit discipline: do not retry garbled terminal output; write command output to a temp file once and read it, then delete it.
