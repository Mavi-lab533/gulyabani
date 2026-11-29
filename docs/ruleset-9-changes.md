# Ruleset 9: what the first measurement changed

This note records a rule change made **after** a measurement, and why. The protocol requires that.

## What we measured first (ruleset 8)

On 2026-11-29 we scanned ten widely used extensions from the official marketplace with the AI court off. The list was frozen before the first run (`measurements/known-good-extensions-manifest.json`, run file `measurements/run-20261129T143039Z-noai.jsonl`).

- Result with ruleset 8: **10 of 10 were marked suspicious.** None was marked clean.
- That is a failure of the rules, not of the extensions. We found it by measuring, and we are not hiding it.

## Why it happened

We read the evidence lines of every false alarm (`scripts/explain_signals.py`). Four causes covered almost all of them:

1. Any single low signal made the whole verdict "suspicious" (a floor of 0.4). A low signal is an observation, such as "this extension starts a process" or "this talks to localhost". Many honest extensions have a few.
2. Rules that were too coarse for real code:
   - local addresses (`127.0.0.1`, `10.x`, `192.168.x`, `fe80::`, and so on) were counted as outside destinations;
   - slices such as `a[::2]` and noise such as `5::` looked like IPv6 addresses;
   - four-part version numbers (`__version__ = "3.0.0.0"`, `== 1.2.3.0`) looked like IPv4 addresses;
   - one zero-width joiner (emoji, notices) or a control character in a data table counted as hidden text;
   - tunnel names matched inside ordinary words (`preserveOriginal` contains `serveo`);
   - a credential name matched inside another word (`disableCookiesUsage` contains `Cookies`);
   - a prompt text that says "do not flag style issues" matched the prompt-injection phrase "do not flag";
   - every `child_process` call was medium, including a language server starting its own binary.
3. Because of (1) and (2), real attack shapes and normal code could not be told apart.

## What changed (principles first, not per sample)

- A low signal is an observation. It is still listed on the card, but it no longer decides the verdict and no longer starts the AI court. Medium and high signals work as before.
- Local addresses are not outside destinations. An outside address next to a local one stays medium.
- Hidden text: a bidirectional control (Trojan Source) or a run of 8 or more hidden characters (the shape of a hidden payload, including runs of variation selectors) is medium. A lone zero-width character or control character is low.
- Child process: medium only when the call's own arguments carry a shell or download marker (`curl`, `wget`, `powershell`, `sh -c`, `shell: true`, a URL, an IP address, and similar). Starting a plain binary is low. The possession check still reports new capabilities that appear between two versions.
- New rule: a credential path within 5 lines of a network destination is `credential_near_network` (medium). This keeps the stealer shape visible even though lone credential names are low.
- A four-part number is read as a version, not an address, only when the text just before it says so (`version`, `==`, `>=`, and similar). The same digits after `connect(` stay an address. A hostile file could imitate this context; that is a known limit.
- Tunnel names must start a host label. A credential name must be a whole path part. The prompt-injection phrase must say what to leave alone ("do not flag this", "do not flag the extension", and so on).

Requirement 16.1 (the severity table) changes with this: `child_process`, `invisible_unicode` and `raw_ip` are no longer always medium. `tests/test_severity_table.py` states the new table.

## What this does not prove

- The ten extensions are now a **development set**. We looked at their evidence to fix the rules, so a good result on them is not independent proof.
- Honest evidence needs a fresh set chosen before looking. We will freeze one and report it separately.
- The rules were made more precise, not weaker in intent. `tests/test_ruleset9.py` keeps the attack shapes (shell or download calls, Trojan Source, hidden-payload runs, outside IP addresses, tunnel hosts, credential plus network, prompt injection) and checks they stay medium or high.
- Two real gaps were found by those tests while writing this change and were fixed before release: the marker check read the wrong text position, and runs of variation selectors were never flagged.
- The contract rules did not change. The contract measurement is untouched.

## Numbers to keep next to this note

| Set | Ruleset 8 | Ruleset 9 |
| --- | --- | --- |
| Ten known-good extensions (development set) | 10 of 10 suspicious (`run-20261129T143039Z-noai.jsonl`) | 0 of 10 flagged (`run-20261129T151748Z-noai.jsonl`) |
| Contracts | unchanged | unchanged |

An intermediate run (`run-20261129T150921Z-noai.jsonl`) flagged 1 of 10 (version numbers such as `3.0.0.0` read as IP addresses). That was fixed and the set was measured again. All three run files are kept.

Offline measurement cannot return "clean" (some checks need the network and are skipped), so the nine-or-ten non-flagged extensions are reported as "could not be checked", never as clean. The claim is only: these ten are no longer flagged.
