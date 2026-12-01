# Live window: what the first run flagged, what we found by hand, and what we changed

This page is the honest account of the live-window measurements (window 1: 614 archives; window 2, section 7: 332 archives; rules only, no AI). It records every
step in order, including the part where our own rules were wrong.

## 1. The window

- 614 extension archives: the newest versions published to Open VSX after the window start recorded in
  `measurements/live-window-manifest.json`, frozen before scanning, at most 5 archives per publisher.
- Offline run, rules only (`--no-ai`), nothing was executed. Run file: `measurements/run-20261130T081907Z-noai.jsonl`.
- The window has no labels. A "suspicious" result there is a question for a person, not a verdict.

## 2. First result (before any rule change)

| Verdict | Archives |
| --- | --- |
| suspicious | 149 |
| could not be checked | 465 |
| malicious | 0 |

An offline rules-only run cannot say "clean", so "could not be checked" is the expected result for an archive with
nothing found. The 149 are not a false-alarm rate; they are the archives a person had to look at.

## 3. Hand review of every archive with a high finding

47 of the 149 had at least one finding of high severity. We read the evidence lines of every one of them
(`reviews/review-log.jsonl`, one line each, format in [review-criteria.md](review-criteria.md)).
**Limit of this review:** for 46 of the 47 we judged from the quoted evidence lines on the review sheet, not from
the whole files; for the one that was not obvious (a theme pack with code) we searched the real `extension.js` for
network, process and dynamic-code use. No archive was run.

| What raised the high finding | Archives | Outcome |
| --- | --- | --- |
| "wallet secret with outbound address" on a generic word (`private key`, `keystore`, `mnemonic`) in library code, UI text, a secret scanner's own patterns, a file-extension list | 33 | false alarm |
| "AI injection" on the plain phrase "AI reviewer" in a sentence about code review | 7 | false alarm |
| "AI injection" on "ignore previous instructions" quoted by a security or AI-governance tool (its detection pattern, test text, or its own prompt guard) | 7 | expected behaviour |
| "disguised file" on a native program under a name that claims no image, font or text type (`.bare` add-on, `python3.14`, `Tool.Worker`) | 3 | false alarm |
| "theme with code" on a skin pack with a customization feature and links to its own pages | 1 | expected behaviour |

(An archive can appear in more than one row.) **Confirmed malicious: 0.** Nothing was reported to anyone, because
nothing met the bar of two independent hard indicators.

## 4. What we changed, and why this is not clean

The three false-alarm shapes were common, so under our own review rule ("fix the rule first, then record the case")
we narrowed three rules:

1. **Wallet secret with outbound address** (`gulyabani/filter/chain_refs.py`): `private key`, `keystore` and
   `mnemonic` now count only when the same file also shows a wallet context (an EVM address, a wallet call, or a
   wallet word). `seed phrase` still counts alone.
2. **AI injection** (`gulyabani/filter/ai_patterns.py`): "AI reviewer" alone no longer counts; it counts when it is
   addressed ("to the AI reviewer", "AI reviewer:", "dear AI reviewer").
3. **Disguised file** (`gulyabani/filter/archive_shape.py`): a native program is disguised only under a name that
   claims an image, font or text type.

Each change has a regression test in both directions (`tests/test_live_window_review_fixes.py`): the harmless shape
no longer raises, and the real shape still does. The full suite passed (3,054 tests) when the change was made.

**Because these rules were tuned by looking at this window, this window is now a development set.** The number after
the fix is not an independent measurement. An independent number needs archives published after this change, which
we have not measured yet.

What we deliberately did not change:

- "ignore previous instructions" quoted by security tools still raises the AI-injection finding. That is the case
  the AI court is for, and it is a documented limit of the rule.
- The "theme with code" rule counts a link text as outbound network. One case in 614, so no change.
- The 102 archives that were suspicious without any high finding were not reviewed by hand yet.

## 5. After the fix (same 149 archives, rules only)

Re-measured with the changed rules (`measurements/run-20261130T101533Z-noai.jsonl`: 149 samples, 150 lines, the first line is the run header).

| | Before | After |
| --- | --- | --- |
| Archives with a high finding | 47 | 16 |
| Verdict suspicious | 149 | 144 |
| Verdict could not be checked | 0 | 5 |

Reading this honestly:

- The high findings fell from 47 to 16 archives. This is the real effect of the change.
- The verdict barely moved (149 to 144), because most of those archives are also flagged by lower-severity
  findings (invisible Unicode, external URLs, raw IP addresses, child processes). Those were never part of the 47.
- The 16 left: 7 archives with the quoted "ignore previous instructions" phrase (security and AI-governance tools,
  for the AI court), 1 theme pack, and 9 with the wallet finding.
- **The wallet rule still fires on 9 archives that we had judged harmless by hand.** The wallet-context check is
  file-wide, so a large bundled library that contains a wallet word or a 40-hex-digit string anywhere is still
  matched. We did not tune this further, because a second round of tuning on the same window would make the number
  less honest. It is a known limit; the next independent window will show how common it is.

## 6. AI court on the 16 archives with a high finding

Run `measurements/run-20261130T123056Z-ai.jsonl` (model muse-spark-1.3 through the Meta Model API, court ran on all 16,
no errors, about 16 minutes in total). This is the same development set, so it is not an independent number.

| Court verdict | Archives |
| --- | --- |
| suspicious | 15 |
| malicious | 1 |
| clean | 0 |

- The court cleared none. By design the AI stage can only raise a verdict, so "suspicious" stays "suspicious".
  Nine of those 15 were judged harmless by hand before; the court did not change that picture, it also did not add anything.
- **The 1 "malicious" is a court error as far as we can tell:** `groovysecurity.whiteout-ai-governance` 1.31.0 is an
  AI-governance tool. Every "ignore previous instructions" hit in its code is one of its own detection patterns with a
  reason text. Its only outside addresses are its vendor site, localhost and placeholders. We read the real file by
  search, not line by line. The finding was not reported to anyone. This is a measured false "malicious" of the
  court and it goes into the README and Devpost numbers as such.
- The court's own reasoning text is not stored in the run row, so we cannot show why it decided this way. Storing it
  is a to-do.

## 6b. AI court on 32 more flagged archives (second batch)

The first court run covered the 16 archives with a high finding. To see what the court does on the rest, we ran it on
32 more archives from the 128 flagged ones it had not seen. **Selection rule, fixed before running:** the first 32, in
manifest order, of `measurements/live-window-still-flagged-manifest.json` that are not in the 16. No archive was
hand-picked (`measurements/live-window-court-batch1-manifest.json`). This is the same development window, so it is
not an independent number.

- **First attempt failed, and we kept its file.** `measurements/run-20261130T185655Z-ai.jsonl`: the court did not run
  on any of the 32. Every row says "AI court skipped: the AI call failed". The terminal showed the model's replies
  were rejected as invalid JSON on all four attempts. The cause is a setting: the answer limit `LLM_MAX_TOKENS` was
  at its default of 1024 and the model's reply was cut off. The `.env` that made the first 16-archive run work is not
  kept, so we did not compare it. We raised the limit to 4096, checked it on one archive, and ran the batch again.
  We did not change any rule or any court prompt.
- **Second run:** `measurements/run-20261130T192957Z-ai.jsonl`, ruleset 11, model muse-spark-1.3 through the Meta
  Model API. The court ran on all 32, no errors, 1 archive needed retries, about 30 minutes in total.

| Result | Archives |
| --- | --- |
| suspicious before and after the court | 32 |
| malicious | 0 |
| clean | 0 |

- The court changed no verdict and cleared none, as designed (it can only raise). Its rows contain one extra
  "flagged code" entry without a severity, on `MRX7999.perplexicode-kilo@4.2.0`; the court's reasoning text is still not
  stored, so we cannot show why.
- The rules-only run these 32 came from used ruleset 10 and this run used ruleset 11. The findings listed in the two
  runs are identical for all 32 (we compared them), so changes 4 and 5 did not change anything here.
- These 32 were already "suspicious" from low and medium findings (mostly external URLs, invisible Unicode, raw IP
  addresses, child processes); none has a high finding. A "suspicious" verdict is a question for a person, not a verdict.

## 7. Second live window (independent of the first)

After the rule changes in section 4, we collected a second window. **Nothing in it was used to change a rule.**

- 332 extension versions, not in the first manifest or the first log (`measurements/live-window-2-manifest.json`,
  frozen before any scan; collection continued after the first window, newest first). Same limits as the first
  window: no labels, nothing executed.
- Offline run, rules only, ruleset 11: `measurements/run-20261201T024020Z-noai.jsonl` (332 samples, no errors).

| Verdict | Window 1 (before the fix) | Window 2 |
| --- | --- | --- |
| suspicious | 149 of 614 | 84 of 332 |
| could not be checked | 465 | 248 |
| malicious | 0 | 0 |

- All 84 suspicious archives are flagged by low or medium findings (mostly invisible Unicode, external URLs, raw IP
  addresses, child processes). Only 5 have a high finding (13 high findings in total). As in window 1, "could not be
  checked" is what an offline rules-only run says when nothing is found; the 84 are archives a person has to look at,
  not a false-alarm rate. The 5 with a high finding are reviewed below, the other 79 after the court part.
- 44 archives had at least one file over 5 MB that the rules did not read. This is listed on their cards.

### Hand review of the 5 archives with a high finding

Read by searching the real extracted files (nothing was run), following [review-criteria.md](review-criteria.md).
These notes are in this document; they are not in `reviews/review-log.jsonl`.

| Archive | Finding | What the code is | Outcome |
| --- | --- | --- | --- |
| AmadeusITGroup.prompt-registry 0.1.0 | AI injection (2) | Its own security-scan worker: "ignore previous instructions" is a detection pattern named "Direct Override" | expected behaviour |
| reflexor-app.reflexor 0.8.1 | AI injection (7) | A prompt guard: the phrases are regex patterns with the reason "Contains ... pattern" | expected behaviour |
| iliketocode2.owui-agent 0.6.2 | AI injection (1) | A system prompt that tells the model never to follow such phrases found in web content | expected behaviour |
| AndreaButtarelli.feega 0.5.0 | wallet secret with outbound address (2) | Bundled Babel and Vite code: `privateKeyLoc` is a parser variable; the wallet context was the word "phantom" in a browser-support table (PhantomJS) | false alarm |
| agenticflowx.agenticflowx 2.6.0 | wallet secret with outbound address (1) | Bundled AWS SDK: `createPrivateKey` for request signing; the wallet context was "phantom" in a user-agent table | false alarm |

**Confirmed malicious: 0.** Nothing was reported to anyone.

Reading this honestly:

- The 3 AI-injection cases are the known limit from section 4 (security tools that quote the phrase): the rule fires,
  and the AI court is the stage meant to look at them (next part). In `reflexor` the phrase also sits in its own test
  fixture, a fake web page marked `malicious` that its test host feeds to its own guard.
- The 2 wallet cases are the known file-wide context limit from section 5, again in large bundled libraries. The
  context word was a new shape for us: "phantom" matches a browser name, not the Phantom wallet. We recorded it and
  did not change the rule, so this number stays independent.
- Out of 332, 2 false alarms with a high finding (0.6%) is a small count; it says the limit exists and is rare in this
  window, not that the rule is fixed.

### AI court on these 5

Run `measurements/run-20261201T043432Z-ai.jsonl` (manifest `measurements/live-window-2-court-high-manifest.json`:
every archive of this window with a high finding, none hand-picked; model muse-spark-1.3 through the Meta Model API,
ruleset 11). The court ran on all 5, no errors, no retries, about 5 minutes in total.

| Court verdict | Archives |
| --- | --- |
| suspicious | 5 |
| malicious | 0 |
| clean | 0 |

- All 5 stayed suspicious, as designed: the court can only raise a verdict. It did not call any of the 3 security
  tools malicious (in window 1 it called one such tool malicious, a false alarm).
- This is the first run that stores the court's reasons (`court_reasons`, `court_debate_summary` in the run file). The
  Hunter argued "clean" for all 5, with quotes. The Devil's Advocate also answered "clean" but quoted no evidence, so
  its answer counted as unproven in 4 of the 5 rows we read. That agrees with our hand review, but it is the model
  agreeing with us on 5 cases, not a measurement of how good the court is.
- The wallet false alarms (feega, agenticflowx) stayed suspicious through the court too; the verdict is carried by
  the rule's high finding, which the court cannot lower.

### The other 79 flagged archives

The 79 suspicious archives without a high finding were read from the evidence of their medium findings: for each archive,
up to 12 medium lines with file, line and quote, printed from a rules-only scan of the same files. **Limit of this review:**
this is the same depth as the first window (quoted lines, not whole files), the 12-line cap means a rule can have more
hits than we saw, and the grouping below is by finding type, not one verdict per archive. Nothing was run. We opened the
real files of 4 archives where the quote alone was not enough (the two PowerShell cases below and the two AI-text cases).

| Finding type (archives) | What the lines turned out to be | Outcome |
| --- | --- | --- |
| invisible Unicode (23) | Character ranges and control-character constants in bundled libraries (KaTeX, markdown entity tables, a bidi-control stripper), and SAP UI5 "saprigi" test-language files made of zero-width characters | false alarm |
| raw IP address (40) | Version and OID numbers (for example the X25519 OID `1.3.101.110`), SVG path data, public DNS resolvers, cloud-metadata block lists, documentation addresses (`192.0.2.x`), and test data of the bundled `zod` library | false alarm |
| child process (27) | Developer and agent tools that start other programs because that is what they are for. Two use PowerShell with an encoded command: `PRYSKY-Studio.ai-agent-remote-control` (reads the user's idle time) and `classgrid.classgrid` (records microphone dictation); we read both scripts | expected behaviour |
| credential near network (6) | Interface and translation strings that name config paths (`~/.aws/credentials`, `~/.config/...`), a setting description, a LibreOffice macro folder | false alarm |
| AI safe claim (1) | "This package is safe." in readme files of bundled npm packages (`jaga.claude-persist-vscode`) | false alarm |
| AI injection (2) | `abacusai.abacusai-agent`: a prompt-guard text that quotes the phrase (expected behaviour). `damun.verifylens`: the marketing sentence "next to your AI reviewer: verified, different..." fires the narrowed rule because of the colon (false alarm, a new shape) | 1 expected, 1 false alarm |

**Confirmed malicious: 0.** Nothing was reported to anyone. We changed no rule: these shapes (library data inside the
file-wide rules, the colon in the AI-reviewer pattern) are listed for the next change, so that this window stays an
independent number. The run files for these 79 are not kept; the table is the record.

## 8. Not measured yet

- The AI court has been run on 48 of the 144 flagged archives of window 1 (the 16 with a high finding and 32 more),
  not on the other 96. In window 2 it has run only on the 5 archives with a high finding, not on the other 79.
- No label exists for either window, so we cannot say how many real attacks they hold. Zero confirmed malicious means
  we found none, not that none exists.
