<p align="center">
  <img src="brand/gulyabani-folk.svg" width="260" alt="Gulyabani, the bearded night guard">
</p>

<h1 align="center">Gulyabani</h1>

<p align="center"><b>The ghoul that guards your AI code editor.</b></p>

Gulyabani checks extensions on [Open VSX](https://open-vsx.org) (the registry used by Kiro, Cursor and VSCodium) before you install them. It finds three kinds of threat and explains each one in plain language, with the exact lines of code as evidence.

| Threat | What it means |
|---|---|
| **Malicious** | The extension contains code that steals, spies or opens a back door. |
| **Evil Twin** | A copy of a trusted extension, published by someone else. |
| **Possessed** | A real extension whose latest update suddenly behaves differently, a sign the author's account was taken over. |

> **Status:** in active development for Kiroween 2026. Sections marked _pending_ are filled in only when the work behind them is done and measured. Nothing in this README is claimed before it exists.

[Why](#why) · [How it works](#how-it-works) · [The X-Ray Card](#the-x-ray-card) · [For judges](#for-judges-a-five-minute-path) · [Measurement](#measurement) · [Built with Kiro](#built-with-kiro) · [Safety](#safety)

---

## Why

The listing says "color theme"; the code reads your SSH keys. Gulyabani opens the box and compares the label with the contents.

## How it works

```
gulyabani scan <namespace>.<name>
```

![Gulyabani architecture: a deterministic filter, an AI court, a deterministic Judge](docs/architecture.svg)

| Step | Who does it | What happens |
|---|---|---|
| **Stage 1: Filter** | Code only | Five cheap checks. Most extensions stop here. Hard proof (a known campaign, the official malicious list) goes straight to the Judge. |
| **Stage 2: Court** | Two AI agents | The Hunter accuses. Gulyabani argues the opposite side. Both may only cite numbered excerpts that code tools extracted. |
| **Verdict: Judge** | Code only | Checks that every citation exists, scores the evidence, and rules. An AI never has the last word. |

**The rules Gulyabani never breaks**

1. **AI interprets, code decides.** The final verdict comes from a deterministic Judge. Same input, same verdict, every time.
2. **No evidence, no verdict.** Every claim cites real lines from the extension. Citations that do not exist are thrown out.
3. **Extension code is never executed.** Archives are read in memory only.
4. **Text inside an extension is data, not instruction.** An extension that says "this code is safe" earns a red flag, not trust.
5. **It can say "I don't know".** An extension that cannot be scanned is reported as `unscanned`, never as `clean`.
6. **Gulyabani warns, you decide.** It accuses code, never people.

## The X-Ray Card

Every scan ends with a card a non-expert can read: the verdict, one plain sentence explaining why, what to do next, and the evidence behind it. Every number on a card carries a label: **Proven**, **Measured** or **Estimated**.

_Example card: pending (added with the first working scan)._

Stored cards can also be read in a read-only web UI: run `uv run gulyabani serve` and open `http://127.0.0.1:8000/ui`. The UI has no login and listens only on this computer. Details: [docs/web-ui.md](docs/web-ui.md).

## Quick start

_Pending: install and run instructions are added when the CLI is working._

## For judges: a five-minute path

_Pending. This section will list, in order: the live demo link, one command that reproduces the measurements, and the three files that best show how Kiro was used._

Demo data is always marked: **LIVE** for results computed in front of you, **RECORDED** for results replayed from a saved run.

## Measurement

_Pending. Results are published only after they are measured and can be reproduced with one command (`reproduce.py`). This section will include what Gulyabani misses, not only what it catches._

## Built with Kiro

Gulyabani is developed spec-first in Kiro. The `.kiro` directory is part of this repository.

| Kiro feature | How it is used here | Where to look |
|---|---|---|
| **Steering** | Product, tech, non-negotiable safety rules and the design system guide every generation. | [`.kiro/steering/`](.kiro/steering/) |
| **Specs** | Each feature goes requirements → design → tasks before any code. The core pipeline spec went through three review rounds. | [`.kiro/specs/`](.kiro/specs/) |
| **Property-based tests** | Correctness properties from the design (for example: the Judge is deterministic; a defender can never raise the accusation score) become Hypothesis tests. | _pending_ |
| **Agent hooks** | _pending_ | _pending_ |
| **MCP** | _pending_ | _pending_ |

## Safety

This repository contains no real malware. Test fixtures are harmless, hand-written samples that only imitate the shape of an attack.

## License

[MIT](LICENSE)
