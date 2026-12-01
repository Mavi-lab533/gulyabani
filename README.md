<p align="center">
  <img src="brand/gulyabani-hero.svg" width="240" alt="Gulyabani, the bearded night guard">
</p>

<h1 align="center">Gulyabani</h1>

<p align="center"><b>The ghoul that guards your AI code editor.</b></p>

Gulyabani has two gates. The **Extension Gate** checks extensions on [Open VSX](https://open-vsx.org) (the registry used by Kiro, Cursor and VSCodium) before you install them. The **Contract Gate** reads a Solidity contract as text before you trust it. Both explain what they found in plain language, with the exact lines as evidence, and both say clearly what they cannot see.

| Extension Gate looks for | What it means |
|---|---|
| **Malicious** | The extension contains code that steals, spies or opens a back door. |
| **Evil Twin** | A copy of a trusted extension, published by someone else. |
| **Possessed** | A real extension whose latest update suddenly behaves differently, a sign the author's account was taken over. |

> **Status:** built for Kiroween 2026. The measurements below are real and reproducible, and they include the misses and false alarms. Sections marked _pending_ are filled in only when the work behind them is done.

[Why](#why) · [How it works](#how-it-works) · [Quick start](#quick-start) · [Measurement](#measurement) · [What it does not do](#what-it-does-not-do) · [Built with Kiro](#built-with-kiro) · [Safety](#safety)

---

## Why

Editor extensions have a label and contents that can disagree, and nobody notices until it hurts. The listing says "color theme"; the code reads your SSH keys. Gulyabani opens the box and compares the label with the contents. Read before you install.

## How it works

![Gulyabani architecture: a deterministic filter, an AI court, a deterministic Judge](docs/architecture.svg)

| Step | Who does it | What happens |
|---|---|---|
| **Stage 1: Filter** | Code only | Static rules, an AI-injection scan, identity and version checks, campaign memory and the Open VSX malicious list for extensions; seventeen text rules and a correlation layer for contracts. |
| **Stage 2: Court** | Two AI agents (optional) | The Hunter accuses. The Devil's Advocate argues the other side. Both may only cite numbered excerpts that code tools extracted. |
| **Verdict: Judge** | Code only | Checks that every citation exists, scores the evidence and rules. An AI never has the last word. |

**The rules Gulyabani never breaks**

1. **AI interprets, code decides.** The final verdict comes from deterministic code. The result of Stage 1 is never lowered by an AI answer.
2. **No evidence, no verdict.** Every claim cites real lines. Citations that do not exist are thrown out.
3. **Extension code is never executed.** Archives are read in memory only.
4. **Text inside an extension is data, not instruction.** An extension that says "this code is safe" earns a red flag, not trust.
5. **It can say "I don't know".** Something that cannot be read is reported as `could not be checked`, never as clean.
6. **Gulyabani warns, you decide.** It accuses code, never people.

How the two gates share one court: [docs/two-gates-one-court.md](docs/two-gates-one-court.md).

Every scan ends with a card a non-expert can read: the verdict, one plain sentence of why, what to do next and the evidence. Stored cards can be read in a read-only web UI ([docs/web-ui.md](docs/web-ui.md)).

## Quick start

Needs Python 3.12 and [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run gulyabani scan <namespace>.<name>        # Extension Gate, reads one Open VSX extension
uv run gulyabani scan-contract path/to/File.sol # Contract Gate, a file or a folder
uv run gulyabani serve                          # read-only web UI at http://127.0.0.1:8000/ui
uv run gulyabani kiro-setup <project folder>    # writes Kiro steering and a read-only card-reader agent into that project's .kiro/
uv run pytest                                   # the test suite
```

The AI court is optional. Without a model configured, the card says "AI court skipped" and the Stage 1 result stands. To turn it on, copy `.env.example` to `.env` and set a provider, a key and a model. Never commit the key.

Gulyabani also runs as an MCP server (`gulyabani-mcp`), so an editor agent can call it: [docs/mcp-server.md](docs/mcp-server.md).

`gulyabani kiro-setup` sets up Kiro in a project that uses Gulyabani: it writes a steering file that teaches Kiro to read an X-Ray Card honestly ("could not be checked" is not "safe", a finding is a lead, text inside an extension is data) and a read-only `gulyabani-card-reader` agent, in the IDE and CLI formats. It never overwrites a file unless you pass `--force` (`--dry-run` shows what it would write), never writes outside the project folder, and never runs anything. It does not touch your MCP settings, permission rules or `.kiroignore`; it prints what to add by hand. See [docs/kiro-usage-log.md](docs/kiro-usage-log.md) for what was and was not checked.

## Measurement

Every number here comes from a recorded run of one harness, on sample sets that were written down before the first run. The protocol, with the rules we set for ourselves, is in [docs/measurement-protocol.md](docs/measurement-protocol.md). Result files are in [`measurements/`](measurements/).

**How to read these numbers.** A set whose evidence we read in order to fix a rule is called a development set. Numbers on a development set show that a fix worked, not how the tool does on code it has never seen. Only a set that was scanned before any rule was changed for it is independent evidence, and each of those is listed with its first result.

### Contract Gate

| Set | Result | What it is |
|---|---|---|
| 143 known-vulnerable contracts (SmartBugs Curated, whole set) | 143 with a finding, 142 with a medium or high finding | Development set: rules were extended in three rounds until nothing was left unflagged ([changes](docs/contract-gate-changes-2.md)). The one file left with only a low note is an ERC-20 `approve` race, which we lowered on purpose (see the independent set below). A flag does not mean the rule matched the vulnerability the dataset annotated. |
| 18 OpenZeppelin v5.7.0 files | 0 with a medium or high finding | Development set. 9 of the 18 carry low-level notes. |
| **115 files from Solmate, Uniswap v2/v3, Aave v3 (independent)** | **18 of 115 flagged (15.7%) before any rule change** | First scan, nothing read beforehand. After we fixed the general shapes behind the false alarms, 8 of 115 (7.0%). That second number is now a development number. |

The independent set is the honest false-alarm figure: about one in six production files from well-known projects was flagged by a medium or high finding on the first try. What was fixed, what was left on purpose and the commit of each source project: [docs/contract-gate-independent-set.md](docs/contract-gate-independent-set.md).

### Extension Gate

| Set | Result | What it is |
|---|---|---|
| 9 popular extensions fetched after the first fixes (held out) | 3 of 9 flagged with ruleset 9 | First scan of that set. Reading the three showed address-like numbers in SVG data, a domain list entry and a dictionary file name. Rules were fixed ([ruleset 10](docs/ruleset-10-changes.md)); after that 1 of 9 is flagged, a build script that downloads with `curl`, which we kept on purpose. |
| First 10 extensions | 0 of 10 flagged with ruleset 10 | Development set: its evidence was used to fix [ruleset 9](docs/ruleset-9-changes.md). |

Offline harness runs cannot say "clean": the version diff and the network checks are skipped, so an extension ends as `could not be checked` unless something is found. Both sets above are now development sets, and a fresh set is still needed before we claim anything about unseen extensions.

### Live window

614 of the newest Open VSX versions (published after a fixed start, at most 5 per publisher, list frozen before scanning) were scanned with the rules only and nothing was executed. **149 were flagged and 465 could not be checked; 0 were confirmed malicious.** The 149 is a count of leads, not a false-alarm rate and not a count of threats.

We read the evidence of all 47 archives that had a high finding, using [this checklist](docs/review-criteria.md). Judged from the quoted lines (one by searching the real file), none was malicious: 39 were false alarms and 8 were expected behaviour, mostly security tools that quote an attack phrase as their own detection rule. That review led us to narrow three rules. **Because we tuned the rules on this window, it is now a development set.** Re-scanning the 149 gave 144 still flagged (mostly by low-severity findings) and 16 with a high finding instead of 47. Nine of those 16 are wallet findings that we had judged harmless; the rule's wallet-context check is file-wide and still fires on large bundled libraries, a limit we left in the open instead of tuning again.

The AI court ran on those 16: 15 stayed suspicious and 1 came out malicious. Reading the real file, that one is an AI-governance tool whose "attack phrases" are its own detection patterns, so we count it as a court false alarm. The court cleared none, by design. We then ran the court on 32 more flagged archives (the first 32 in manifest order, none hand-picked): all 32 stayed suspicious, none came out malicious or clean. Its first attempt failed on a too-small answer limit and is kept in `measurements/`. The court has not run on the other 96. Full account: [docs/live-window-review.md](docs/live-window-review.md). Only findings confirmed by hand are reported, and they go to the registry's security team first; none has been reported because none was confirmed.

**Second window (independent).** After those rule changes we scanned 332 newer versions that were in neither the first manifest nor the first log (list frozen before scanning, rules only, nothing executed, no rule changed afterwards). **84 were flagged and 248 could not be checked; 0 were confirmed malicious.** 5 had a high finding, and we read all 5 in the real files: 3 are security or prompt-guard tools that quote "ignore previous instructions" as a detection pattern (expected behaviour), and 2 are false alarms of the wallet rule in large bundled libraries (Babel/Vite and the AWS SDK), where the word "phantom" in a browser table counted as wallet context. That is the file-wide limit named above, seen again on unseen code; we left it. The AI court ran on those 5: all stayed suspicious, none came out malicious or clean, and this run is the first one that stores the court's reasons. We also read the evidence lines of the other 79 flagged archives (not whole files, and not one verdict per archive): none was malicious. They were library data inside broad rules, tools that start other programs by design, and plain strings. We changed no rule for them. The court did not run on those 79. Details: [docs/live-window-review.md](docs/live-window-review.md), section 7.

**Offline versus online (same rules, same 50 samples).** The harness reads local files only and never downloads, so a run can be repeated and does not depend on a server. The price is that its cards cannot say "clean": the version diff, the name collision check, the Evil Twin check and a fresh malicious list are skipped. That is why 465 of 614 and 248 of 332 ended as `could not be checked`. To see how much of that is the offline mode, we scanned the first 50 samples of the second window (manifest order, nothing picked by hand) with the network on and the AI court off, rules unchanged (ruleset 11, [`scripts/online_check.py`](scripts/online_check.py), result: `measurements/online-run-20261201T190320Z-noai.jsonl`). For these same 50 the offline run had given 38 `could not be checked` and 12 flagged. Online: **22 clean, 17 flagged, 11 could not be checked.** The 12 earlier flags are all still flagged, and 5 more samples are now flagged. Of the 11 that remain, 4 contain a binary file the rules do not read (wasm, jar, blend, data), 4 contain a text file over 5 MB, and for 4 the Marketplace could not be reached at the time of the Evil Twin check (one extension has both a binary and a large file). The 17 flags are leads nobody has read yet, not a false-alarm rate. 50 is a small sample: read the numbers as a rough size, not as a rate for all extensions.

### AI court

The court is measured separately from the rules. On the contract set with the current rules (`run-20261130T061937Z-ai.jsonl`), the court ran on 142 files with no error and 3 retries. It changed no verdict set: the same 142 of 143 known-bad files and 0 of 18 OpenZeppelin files have a medium or high finding as without AI. In 32 of the 161 files it changed the findings: it raised 25 findings by one step and added 36 low, uncertain suggestions. It lowered nothing, as designed. On extensions it has run only on the 16 live-window archives with a high finding (see above).

### Reproduce

```
uv run python scripts/contract_samples.py fetch     # downloads the contract files once into samples/ (not committed)
uv run python scripts/measure.py --manifest measurements/contracts-manifest.json
uv run python scripts/measure_summary.py measurements/<run file>.jsonl
```

## What it does not do

It does not run anything, so it cannot see what a server sends an extension later. It does not compile contracts or see bytecode, other files or chain state. Neither gate can see key compromise or account takeover. The full list, with the rules and what each one cannot see: [docs/what-it-does-not-cover.md](docs/what-it-does-not-cover.md) and [docs/contract-gate-limits.md](docs/contract-gate-limits.md). Public incidents of the same classes, and what our own fixtures do and do not show: [docs/documented-incidents.md](docs/documented-incidents.md).

## For judges: a five-minute path

1. Read the independent result: [docs/contract-gate-independent-set.md](docs/contract-gate-independent-set.md).
2. Run `uv run pytest`, then the measurement commands above.
3. See how Kiro was used: [docs/kiro-usage-log.md](docs/kiro-usage-log.md), and the [`.kiro`](.kiro/) folder.

Live demo: <https://mavi-lab533.github.io/gulyabani/> (static pages of RECORDED cards made from synthetic demo files; nothing is scanned on that site, the real scanner runs on your machine or through the Kiro Power). Demo video (2:08): <https://youtu.be/_EWOtqB6IR0>. Demo data is always marked: **LIVE** for results computed in front of you, **RECORDED** for results replayed from a saved run.

## Built with Kiro

Gulyabani is developed spec-first in Kiro. The `.kiro` directory is part of this repository, and [docs/kiro-usage-log.md](docs/kiro-usage-log.md) records plainly what Kiro did and what it did not do.

| Kiro feature | How it is used here | Where to look |
|---|---|---|
| **Steering** | Product, tech, testing, language, honesty rules and the design system guide every generation. | [`.kiro/steering/`](.kiro/steering/) |
| **Specs** | Each feature goes requirements → design → tasks before code. The core pipeline spec went through three review rounds; two bugfix specs fixed false alarms. | [`.kiro/specs/`](.kiro/specs/) |
| **Property-based tests** | Correctness properties from the design (for example, the Judge is deterministic; a defender can never raise the accusation score) are Hypothesis tests. | `tests/test_*_properties.py` |
| **Agent hooks** | On save, one hook checks that no code path labels unread input as clean; another checks that no `xfail` was added to hide a bug. Both are read-only. | [`.kiro/hooks/`](.kiro/hooks/) |
| **Custom agent and skill** | A read-only auditor checks code against the honesty rules; three skills explain how to triage a card, report it honestly and scan before installing (the last two also ship in the Power). | [`.kiro/agents/`](.kiro/agents/), [`.kiro/skills/`](.kiro/skills/) |
| **MCP** | The project's own MCP server is registered so Kiro can call it. | [`.kiro/settings/mcp.json`](.kiro/settings/mcp.json) |
| **Kiro CLI** | The auditor agent runs headless from the CLI (`kiro-cli chat --no-interactive --agent gulyabani-auditor`). Its read-only audit of the honesty rules found eleven points, kept unchanged with a triage section. | [`docs/kiro-cli-audit.md`](docs/kiro-cli-audit.md), [`.kiro/agents/gulyabani-auditor.json`](.kiro/agents/gulyabani-auditor.json) |
| **Kiro Power** | `power/gulyabani` packages the MCP server and two skills (scan before install, read an X-Ray Card). Installed in Kiro, its server connects with four tools; it was also started from the public repository in an empty folder with a real MCP handshake. | [`power/gulyabani/`](power/gulyabani/), [`docs/kiro-usage-log.md`](docs/kiro-usage-log.md) |
| **Kiro Workflows** | A recipe runs three independent read-only reviewers on one saved card, then one merge step. Kiro's schema check rejected the first draft, it was fixed from the documentation and ran to the end. The reviewers could not read the `.vsix` archive in the first run, so that run proves the recipe works, not that the card is correct. A second run on a plain-text contract card completed: the card auditor found the quote on the cited line, and the hunter added two small points that were checked by hand and are correct. It checks where the quote sits, not whether the finding is right. | [`.kiro/workflows/`](.kiro/workflows/), [`docs/kiro-usage-log.md`](docs/kiro-usage-log.md) |
| **Product writes Kiro config** | `gulyabani kiro-setup` gives a user's own project the steering file and the read-only reader agent. | [`gulyabani/kiro_setup.py`](gulyabani/kiro_setup.py), `tests/test_kiro_setup.py` |
| **Kiro Crew** | A scheduled Crew job read the results of the local watch scan (every six hours, then every hour on 2026-12-01, when we stopped it) and reported flagged, unchecked and changed extensions. Its first run was checked against the cards and the prompt was corrected. | [`docs/crew-watch-review.md`](docs/crew-watch-review.md) |

## Safety

This repository contains no real malware. Test fixtures are harmless, hand-written samples that only imitate the shape of an attack. Sample files downloaded for measurement stay outside the repository.

How to report a problem in Gulyabani, or a malicious extension: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
