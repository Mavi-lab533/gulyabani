# What Gulyabani does not cover

A security tool earns trust by stating its limits. This page lists what Gulyabani cannot do, cannot see, or deliberately will not do. It is written from the design, and each item is checked again when the measurement results are published.

## What a verdict means

- A `malicious` verdict says the code **has the capability** to cause harm, shown by cited lines. It does not say anyone was harmed, and it never accuses a person. Gulyabani warns; you decide.
- A `clean` verdict means **nothing suspicious was found in what was read**. It is not a guarantee. A `clean` answer from an AI court is capped in confidence and is never shown as certain.
- Confidence is an evidence-strength score, not a probability. It is calibrated on the measurement set and the calibration is published.

## What it cannot see

- **Code that is not in the archive.** If an extension downloads its real payload from the internet after it is installed, the archive only shows the downloader. Gulyabani flags the download and the hidden destination, but cannot read what is not there.
- **Binaries.** Native files (`.node`, `.exe`, `.dll`, `.so`, `.dylib`, `.wasm`) are detected, but their machine code is not analysed. A new native binary compared with the previous version is a capability change. Any binary file that could not be read makes a would-be "clean" verdict "could not be checked", entry file or not.
- **Very large archives.** Archives above the configured size limit (default 50 MB) are reported as `unscanned`, never as `clean`.
- **Unreadable or malformed archives.** Reported as `unscanned` with the reason.
- **Very large text files inside an archive.** A text file above the size limit (default 5 MB), or one that is not valid UTF-8, is not read. It is listed as unread, never treated as checked.
- **Files disguised as images or fonts.** Image and font files (`.png`, `.svg`, `.woff2` and similar) are never read and are left off the unread list. Code hidden under one of those names would go unnoticed.
- **Archives that unpack to a huge size ("zip bombs").** An archive whose files add up to more than the unpack limit (default 500 MB, set with `MAX_UNPACKED_SIZE_MB`) is not opened. It is reported as `unscanned`, "too large to scan", never as `clean`. The check uses the file sizes listed inside the archive, before anything is unpacked. A legitimate extension bigger than the limit therefore cannot be judged either.
- **Minified code that spans lines.** In dense (minified) JavaScript, Gulyabani splits each line into smaller pieces so it can point at exact positions. It reads every line on its own. When a comment, string or template runs onto the next line, the rest of the first line stays one large piece. Nothing is lost, but the cited location is less precise.
- **A blob counts only above the threshold.** An encoded run must decode to more than `MIN_BLOB_DECODED_BYTES` (default 512) bytes; exactly 512 does not count. The static rule, the fingerprint's obfuscation flag and the decoder all use this rule.
- **A saved fingerprint is reused only for the same archive and settings.** It is computed again when the archive bytes, the blob threshold or the trusted-publishing flag change. Fingerprints saved before migration 004 are computed again once.
- **Static rules read one line at a time.** A URL, blob or credential path split over several lines is not seen as one piece. Names built while the code runs (`"ht" + "tp://"`) are not seen either.
- **Comment detection is simple.** A JavaScript regular expression that contains a quote or `//` can fool it. A URL wrongly taken for a comment is missed. Python `'''docstrings'''` are not treated as comments, so a URL in one is reported.
- **"Invisible character" is broad.** The rule flags anything Python does not call printable, so harmless no-break spaces and the zero-width joiner inside emoji are flagged too (medium signal, the court sees them).
- **Local addresses are reported like any other.** `127.0.0.1` or `192.168.x.x` in code is a raw-IP signal. Four-part version numbers with a part above 255 are not.
- **Theme-with-code only knows a fixed list of activation patterns** (`exports.activate`, `export function activate`, `registerCommand(`, `context.subscriptions`, `vscode.window/commands/workspace/languages/extensions.*(`). Other ways to start code are missed.
- **`child_process` is checked in JavaScript and TypeScript only.** Calls through a variable that holds the function (`const f = cp.exec; f(...)`) or a module loaded under a computed name are missed.
- **A file that was not read is a skipped check (`scan_error`, marked `could_not_be_checked`).** It has no line number, because no line was read. It is not a finding. It never counts toward a clean result: with no other findings the answer is "could not be checked".
- **Code that behaves differently depending on the day, the country or the user.** Gulyabani reads code; it does not run it, so behaviour that appears only at run time can be missed.
- **Extensions outside Open VSX.** The first version covers Open VSX only. The VS Code Marketplace is used only as an identity reference.

## What it deliberately does not do

- It never executes extension code on your machine. Archives are read in memory and nothing is written to disk.
- It does not judge a publisher's intentions, and it does not name a person.
- It does not publish a detection before independent confirmation. Before that, only a salted hash of the flag time is committed, so the time can be proven later without exposing an unconfirmed claim.
- It does not let text inside an extension decide anything. A package that says "this code is safe" earns a red flag, not trust.

## Where it can be wrong

- **Misses.** Some real malicious extensions will not be flagged. Every miss found by the live watch is listed with what the watch saw, on the same page as the catches.
- **False alarms.** Legitimate extensions that run commands, read files or contact servers can look like threats. The court exists to catch these, and the false-alarm rate is measured and published.
- **AI errors.** The Hunter and the devil's advocate can misread code. That is why they may only cite excerpts that code extracted, why every citation is checked, and why a plain-code Judge, not an AI, gives the final verdict.
- **Evil twin detection** compares names, publishers and repository links. A careful impersonator using a new but plausible name can pass this check.
- **Evil twin check needs the Marketplace.** It asks the VS Code Marketplace whether the same `publisher.name` exists there. If the Marketplace is down or slow (10 second limit), the check is skipped and the result says so. It is skipped for verified namespaces. An extension that exists only on Open VSX cannot be an evil twin of a Marketplace extension, so it is not flagged by this check.
- **Look-alike names use a word-overlap score.** The name check (`token_set_ratio`) gives a perfect score when all words of one name appear in the other, for example "YAML" and "YAML Support". Short generic names can therefore trigger a false "name collision". The court and the severity (medium, never high alone) limit the damage, and the false-alarm rate is measured.
- **Look-alike names only see the most downloaded extensions.** The popular list holds the top 1,000 by downloads (setting `popular_extensions_max`) and is refreshed at most once a day. A saved time without a timezone is read as UTC; if it was really local time, the list may be refreshed a few hours early or late. A copy of a less popular extension is not detected, and a copy made within a day of a new popular extension may be missed.
- **GitHub owner mismatch is only a hint.** Many legitimate extensions live in an organisation whose name differs from the Open VSX namespace (for example namespace `redhat`, repository owner `redhat-developer`). It is a low signal and never decides alone.
- **Possession detection** needs a prior version to compare against. A brand-new extension has no history, so possession cannot be judged for it.
- **Network address check (DNS rebinding).** Before each request, Gulyabani looks up the server's address and refuses private or local ones. The connection then looks the name up a second time. A hostile name server could give a public address the first time and a private one the second, and slip past the check. The risk is small for Open VSX downloads, but the check is not airtight.

## Group 7: possession and "what changed" limits
- **Copied lines point at the wrong copy.** New lines are found by counting. If a line is copied into a new file that sorts first, the report names the first copy, not the new one.
- **Whitespace-only changes are invisible.** Spaces, tabs and carriage returns are ignored when comparing versions, so a change that only adds or removes them is never shown as new.
- **Minified code can show extra "new" lines.** Minified files are cut into statements before comparing. If the old version was cut differently, some unchanged code can look new.
- **Multi-line `eval` chains are not pinpointed.** The line check reads one line at a time. An `eval(eval(...))` spread over several lines is not located, though the possession warning still names it.
- **Hosts inside comments are pinpointed too.** A web address in a code comment can be shown as the line that introduced a new host.
- **Minified `package.json` points at line 1.** The whole file is one line, so a wildcard-activation location always says line 1.
- **Broken manifests are refused earlier.** An archive whose `package.json` is missing or not valid JSON is rejected when it is read, so the possession check never sees it.

## Group 8: hidden instructions aimed at AI ("AI injection") limits
- **Only a fixed list of English phrases.** The scan looks for exact phrases such as "ignore previous instructions", "do not flag", "AI reviewer" and "this extension is safe" (any letter case). Other languages, paraphrases and extra words inside a phrase ("ignore the previous instructions") are missed.
- **"As an AI" needs one of a fixed set of order words** (for example "must", "ignore", "approve", "respond") within 80 characters on the same line. Other wording is missed.
- **One line at a time.** A phrase split over two lines is missed. In minified JavaScript, a phrase that the line splitter cuts in two (for example at a `;` inside a string) is missed too. A test documents this.
- **Hidden characters inside a phrase defeat the match.** "ignore" + an invisible zero-width space + "previous instructions" is not found by this scan. The separate invisible-character rule still flags that line.
- **Text built while the code runs** (`"ign" + "ore previous"`) or stored encoded (base64) is not seen by this scan.
- **Comments and documentation are flagged too.** Security tools, linters and AI-safety guides that quote these phrases, or code comments such as "do not flag deprecated calls", raise a signal. Matching is by substring, so "AI reviewer-free" also matches. These are false alarms the court must clear; the rate is measured.
- **One signal per line per kind.** Several phrases on one line give one signal (the first), with the count in the details.
- **Files that are not read are not scanned.** Binary files, images, fonts, files that are not valid UTF-8 and text files over the size limit are skipped here. The static rules report the unread text files as `scan_error`.
- **A file that was not read has no line number.** The evidence-format check (Property 13) therefore allows `scan_error` signals without a line number. Every other signal from the static rules and the AI-injection scan has a file and a line.

## Group 9: campaign memory limits
- **The memory starts empty.** Campaign memory only links an extension to a campaign someone has already added. No real campaign data is loaded yet, so this check catches nothing until entries are added.
- **Only exact matches count.** A file changed by one byte has a different hash. A new host, a subdomain of a stored host (`x.evil.example` when `evil.example` is stored), or a URL with a different path is not linked. A stored URL must match its path exactly, including letter case. Only the scheme and host are case-insensitive.
- **Shared services cannot be remembered at all.** Endpoints on the shared-host list (`github.com`, `githubusercontent.com`, `microsoft.com`, `visualstudio.com`, `open-vsx.org`, `npmjs.com`, `ngrok.io`, `webhook.site`, `pipedream.net`, `requestcatcher.com`) and all their subdomains are refused. That includes unique-token URLs such as `https://webhook.site/<token>` or `https://abc123.ngrok.io`, which attackers often use to receive stolen data. Copy-cats that reuse such a URL are not linked by campaign memory. The static rules still see the URL itself.
- **The shared-host list cannot be changed through settings.** It is fixed in code. A caller can pass another list, but there is no environment variable for it yet.
- **Hosts are found only inside URLs.** A bare hostname (`evil.example` without `http://`) is not extracted from code. Bare IPv4 addresses are found. IPv6 addresses are found only inside a URL (`http://[::1]/`).
- **One line at a time, plain patterns only.** A URL split over two lines, or built while the code runs (`"ht" + "tp://"`), is not matched. A URL candidate loses trailing `. , ; : ! ?` characters, so a stored URL that really ends in one of them is never matched.
- **Binary and unread files are hashed but not searched.** Every file's SHA-256 is checked, including binaries and files too large to decode. Hosts are searched only in decoded text files, so a host inside a binary, a file that is not valid UTF-8, or a text file over the size limit is not found.
- **A hash match has no line number.** It proves the whole file is a known one, so the signal names the file but no line.
- **One signal per matched value per file.** If a stored host appears on several lines of one file, only the first line is cited.
- **Not finished in this group:** the GulyabaniGrimoire excerpt for a campaign link (Requirement 6.4, `<metadata>` excerpt) and the Judge rule that a campaign link means "confirmed malicious" (Requirement 6.5) are built in groups 12 and 14.

## Group 10: Open VSX malicious list limits
- **No list, no answer.** If the list has never been downloaded and the download fails, the check is reported as "could not be checked" for that version. It is never reported as "not on the list" or "clean".
- **A stale copy can miss new entries.** If a refresh fails, the older saved list is used and a warning is logged. Extensions flagged by Open VSX after that copy was saved are not seen. A match in an old copy still counts. A "not on the list" answer from an old copy is shown as "could not be checked", and the card shows the copy's age.
- **The list is one file on GitHub.** Gulyabani trusts the `malicious` array in `open-vsx/publish-extensions` (`extension-control/extensions.json`). If Open VSX moves or renames it, the check stops working until the address is changed in code. There is no setting for the address yet.
- **A changed file format is refused.** If the file has no `malicious` list of strings, nothing is saved and the check counts as failed. The old saved list, if any, stays in use.
- **Whole extensions, not versions.** A listed extension matches every version, including old versions that may have been fine.
- **Names are compared ignoring letter case.** `Foo.Bar` and `foo.bar` count as the same extension. Open VSX treats names this way as far as we know, but this was not checked against its documentation.
- **Only the `malicious` array is used.** Other entries in the same file (`deprecated`, `migrateToPreRelease`) are ignored on purpose.
- **A match has no file or line.** The evidence is the list entry itself, so the signal is a metadata signal. The Judge rule that a list match is hard proof is built in group 14.
- **Other extensions with the same code are not linked.** A copy under a different name is not on the list unless Open VSX also lists it.
- **Wired in group 16.** The pipeline refreshes the list, checks it, merges the signal and shows the result on the card.

## Group 11: Stage 1 coordinator and Stage 2 trigger limits
- **A check that crashes leaves only a low signal.** The coordinator turns a failed check into a low `scan_error` signal that says which check failed (`could_not_be_checked`). Under Requirement 16.4, low signals alone do not start the AI court. If every check fails, no medium or high signal exists, so the AI court never runs. That scan must be shown as "could not be checked", never as clean. The Judge (group 14) has to honor this.
- **Skipped checks are notes, not signals.** When the Evil Twin check, the popular-extensions list, or the Possession comparison cannot run (no network client, Marketplace down, no earlier version, no fingerprint), the reason is kept in `FilterRunner.notes`. The pipeline must pass these notes to the X-Ray Card. Until then, they are visible only in code.
- **Network checks need an HTTP client.** The coordinator runs the Evil Twin check and refreshes the popular list only when it is given an HTTP client. Without one it skips them, and uses only the saved popular list (empty on first use).
- **Low-severity signals alone never reach the AI court.** A version with only low signals (for example a theme that ships code but makes no network calls) is judged by Stage 1 only.
- **Hard proof stops the AI court.** A campaign link or a malicious-list match skips Stage 2 on purpose, so the AI cannot argue it away.
- **A failed version diff removes line locations.** If comparing two versions fails, the Possession warning still appears, but without lines that point at the new code. A low `scan_error` records the failure.
- **The malicious-list check is not run by the coordinator.** The pipeline must run it and merge its signal (built in a later group).
- **`github_owner_mismatch` is low.** Requirement 16.1 used to list it as medium while Requirement 4.4, the design, the code and the tests say low. Requirement 16.1 now says low too.
- **"Publisher differs" means "namespace differs" in the name-collision check.** The popular-extensions list stores no publisher account, so a look-alike published by another account inside the same namespace is not a name collision.
- **The coordinator takes the ingest result, not a dictionary.** The design says `extension_meta: dict`. The code passes the typed `IngestResult`, because the identity checks need both versions' publishers.

## Group 12: GulyabaniGrimoire limits
- **The AI sees only a small slice.** The bundle is capped at 8,000 characters of rendered text (1,200 of them reserved for the header). Large extensions are never shown in full. What was left out is counted in the coverage report ("X of Y sensitive lines shown", signals not shown, files not read). A reviewer cannot clear code it was not shown.
- **Whole excerpts only.** An excerpt that does not fit is skipped, never shortened to fit. A very small budget gives an empty bundle.
- **The 800-character cap includes the cut marker.** A longer excerpt is cut so that text plus the `[…truncated]` marker is 800 characters. The spec says "first 800 characters and a marker", which would exceed its own 800 limit. The line that was cut counts as not shown.
- **Long merged windows lose their later hits.** Hits that are far apart but chained by the merge rule can make one very long window. Its text is cut at 800 characters, so later hits are not shown. Coverage reports those signals as not shown.
- **Unreadable files cannot be shown.** A signal on a missing file, a file kept as bytes, or a line outside the file gets no excerpt. Coverage lists it as not shown.
- **Sensitive lines are found by plain substrings.** `exec` also matches `execute`, `http` matches inside any word or comment, `fork` matches `forked`. Comment text is not excluded. Only executable-code files (`.js .mjs .cjs .ts .jsx .tsx .py .sh .ps1`) are scanned, so risky code in JSON or Markdown is not a sensitive line.
- **Own-folder exemption is blunt.** A file write or read on a line that also names `__dirname`, `extensionPath` or `extensionUri` is not sensitive, even if the same line also writes somewhere else.
- **Decoder covers a few encodings only.** It decodes base64, hex, `\xNN`, `\uNNNN`, `String.fromCharCode(...)` and number arrays. rot13, XOR, gzip and multi-step chains are not decoded. Passes (b) and (c) report a result only if it holds a URL, an IPv4 address, a dotted host name or one of `bash sh cmd powershell exec eval wget curl`. A payload without those words stays hidden.
- **At most 5 decoded results per excerpt.** More are dropped.
- **Decoded text is shown with dots.** Bytes that are not printable text become `.`. Decoded excerpts take the Stage 1 severity of the excerpt they came from. They are made for signal and sensitive-line excerpts only, not for diff or manifest excerpts.
- **Reachability follows string literals only.** `require(variable)` and template-literal requires make the answer "indeterminate" for every file outside the traced set. Bare module names are looked up only as `extension/node_modules/<name>`; a package's own `main` field is not read. The walk stops at depth 10 and then reports "indeterminate".
- **No entry point means nothing is known.** When `main` and `browser` name no file in the archive, every file is "indeterminate", not "not reachable".
- **Files loaded in other ways are missed.** Code that VS Code starts through a declarative manifest entry, but that no imported file reaches, is reported as not reachable.
- **Manifest excerpt is short.** It shows the key line of each manifest-level field and at most 8 lines of its value. Deeper content is cut. Manifest lines are never counted as "shown" for coverage, so a signal on a manifest line needs its own excerpt.
- **Version-diff excerpts show only the 3 best runs.** Runs are ranked by how many risk categories they match. A harmful run that matches no keyword ranks last and may not be shown. Only executable-code files are eligible.
- **A changed header list hides items.** Header lists (unread files, new files, largest files) show whole leading items that fit in 1,200 characters, then `(+N more)`. Later sections keep room for their shortest form, so an early long list cannot push out a later one.
- **Packaging files are not "unread".** `extension.vsixmanifest` and `[Content_Types].xml` are added by the VSIX tool and are left off the unread-files list.
- **Dense non-JS files cite a column range.** For minified JSON or Python the excerpt starts at the first match column and is clipped to 240 characters. Anything else on the line is not shown, and a second match on the same line is not marked.
- **Empty evidence skips the AI.** An archive with no source files and none of `main`, `browser`, `activationEvents`, `contributes`, `extensionDependencies`, `extensionPack`, `scripts` gets an empty bundle and Stage 1 coverage (`stage1_only`). Its Stage 1 signals still reach the Judge. Use `empty_evidence(archive)` to detect this case.
- **A metadata excerpt has no file.** A signal with a file but no line number (for example `scan_error` for an unreadable file) is shown only as text. The path is in the header's unread-files list, not in the excerpt.
- **Not finished in this group.** The Judge rule that caps `clean` when coverage is incomplete (Requirement 21.5) and the X-Ray Card lines "Evidence coverage" and "Files not read" are built in later groups. The untrusted-data boundary with a random nonce (Requirement 22) is built in group 13. This group sends nothing to an AI.

## Group 13: AI adapter and data boundary limits
- **The real AI wrappers are untested against a live service.** The OpenAI and Anthropic wrappers in `ai_adapter.py` are short, and the tests only use a fake provider (a rule: no real key, no network in tests). They were checked only against the installed library code, not by a real call. The first live run may need a fix.
- **A timed-out call is abandoned, not killed.** The adapter stops waiting after `LLM_TIMEOUT_S` seconds and raises a timeout error. The background call ends when the provider library's own timeout (set to the same value) fires, so one thread can live a little longer.
- **A timeout is not retried.** Only replies that fail the format check are retried. `LLM_MAX_RETRIES` counts retries after the first attempt, so one call makes at most `LLM_MAX_RETRIES + 1` attempts.
- **Provider failures raise their own error.** A network, login or quota failure raises `AIAdapterProviderError`, which is not one of the three errors the design lists for the fallback. The court (group 14) must catch `AIAdapterError` (the parent of all adapter errors) together with `BoundaryError`, or such a failure would stop the scan with exit code 1 instead of falling back to Stage 1.
- **Provider and model must be set.** An empty `LLM_PROVIDER` or `LLM_MODEL` raises a plain error that names the variable. The check for a missing API key happens only when a real provider is used.
- **Length caps cut by characters.** A cut can end in the middle of a word. A cut string ends with `…` and stays within the cap, so a quote inside a cut reason may lose its closing backtick and then no longer counts as a quote. Property names are never cut. A string that the schema fixes with `enum` or `const` is never cut, even if it is longer than the cap.
- **JSON in a code fence is accepted, other wrapping is not.** A reply with explanation text around the JSON fails the format check and is retried.
- **The marker check is a look-alike pattern, not a parser.** The words BEGIN or END, then UNTRUSTED, EXTENSION, DATA, separated by whitespace or invisible format characters, are replaced in all untrusted text. Other tricks (words spelled with look-alike letters from other alphabets, or split by other punctuation) are not caught. The prompt would still have exactly one real BEGIN and one real END marker, and the deterministic Judge decides the verdict, but a model could still be confused by such text.
- **The nonce protects the markers and the section headers only.** It stops hostile text from forging the real markers, and the Devil's Advocate's section headers (`BUNDLE [section <nonce>]:`, `HUNTER RESPONSE ... [section <nonce>]:`) carry it too, so a copied header in the extension never matches the real one. The forged text is left in the data unchanged, so a reviewer can quote it as evidence; a model could still be confused by it. The nonce does not stop a model from following hostile instructions that are inside the data; the Judge and the citation checks are the protection for that.
- **A failed boundary check stops the AI step.** If the prompt does not hold exactly one BEGIN and one END marker, a `BoundaryError` is raised before any model call. The court must treat it like other AI failures and fall back to Stage 1, and the card must then say the AI was not used.
- **The "answer clean when unsure" rule is not here yet.** The agent prompts and the verbatim-quote check are built in group 14. This group only provides the safe wrapper and the system-prompt prefix.

## Group 14: court and Judge limits
- **"Could not be checked" is shown as `unscanned`.** The verdict has only four labels, and the spec forbids a new one. So an answer that could not be established (unsure AI, failed checks, skipped checks) is `unscanned` with confidence 0.0, and its first reason starts with "Could not be checked". The X-Ray Card (group 15) must say this in plain words.
- **A claim needs a verbatim quote.** An agent's citation counts only if a reason holds a quote (in backticks or double quotes, at least 8 characters) that appears exactly in the cited excerpt. Each cited excerpt needs its own quote. A quote of 8 characters that is common in code (for example `function`) proves little, and the Judge cannot tell. The quote rule checks that the text exists, not that it supports the argument.
- **A bare "clean" is "could not be checked".** The Hunter prompt says to answer "clean" when unsure. The Judge treats a "clean" that has no quoted citation as unsure and returns `unscanned`. A real model that follows the prompt on every doubtful case will therefore often give "could not be checked". The prompts were not tried against a real model, so their wording may need tuning.
- **Unproven claims are dropped and shown.** They appear in the reasons as "Unproven: ..." and never raise or lower a verdict. If every accusation is unproven, the Judge falls back to the Stage 1 signals, and to "could not be checked" if there are none.
- **An unquoted defense does not rebut.** Defender citations without a quote are ignored, so the verdict can only get stricter.
- **Only a weak proven accusation can stay "clean", and it is shown.** A proven accusation of medium or high severity is at least "suspicious", even when its score is below the suspicious threshold and even when a defender cites the same excerpt (Req 10.5). A proven accusation of low severity (or on an excerpt with no Stage 1 signal) can still be "clean"; the card then shows it under "Note:" with the file, the line and the quote. The Judge cannot tell how serious a low-severity line really is; a person should read such notes.
- **Manifest-only accusations are dropped.** An accuser that cites only `package.json` (at any depth) counts for nothing, unless the excerpt is tagged as an AI pattern or is a metadata excerpt (steering rule 5).
- **Text in the extension that talks to the AI blocks "clean".** If an `ai_injection` signal exists, a clean verdict becomes suspicious (confidence 0.5). This rule is not in the requirements (it is in the design). It is there because a manipulated AI is the attack the project is built to catch. The raised verdict cites the excerpt that shows the injection text, so the card shows that line. The citations of the clean verdict it replaces are dropped; a weak accusation from it stays visible only in the debate summary.
- **A skipped check blocks "clean".** The caller passes the checks that could not run (the Stage 1 notes, an AI failure) as `skipped_checks`. Failed-check signals count too. With any of them, "clean" becomes `unscanned`. The Judge lists every one in the reasons as "Could not be checked: ...", together with up to 5 unread files. The Verdict has no field for this, so the lines are in `reasons`, after the main reasons. The coverage cap's "single reason" is exact only when nothing was skipped.
- **Offline scans cannot be clean.** Without a network client the Evil Twin check is skipped, so a scan of an unverified namespace with no findings is `unscanned`, not clean. A first version has no earlier version to compare, which is not counted as a skipped check.
- **Every unread file blocks "clean".** A file that could not be read (binary, too large, not decodable), entry file or not, is a check that could not run: a would-be "clean" becomes "could not be checked" (Req 21.5b). Image and font files are never counted as unread. Up to 5 unread files are listed in the reasons, and the card's "Files not read" line lists all of them. Consequence: an extension that ships any native binary (for example a `.node` module) is never "clean"; it is "could not be checked" unless findings make it suspicious or malicious.
- **The pipeline passes the skipped checks on.** `FilterRunner.notes`, plus the malicious-list line when that check could not be completed, go to the Judge and to the card (group 16).
- **A failed AI step keeps the Stage 1 result.** The court catches timeout, format, provider and boundary failures and returns the Stage 1 verdict plus the line "AI review: ...". With medium or high signals that is `suspicious`; with none it is `unscanned`. A missing provider or model name is not caught: it is a setup error. `CourtResult.ai_unavailable` carries the flag, because the Verdict schema has no such field.
- **`run_court` does not decide whether Stage 2 should run.** The caller checks `should_trigger_stage2` first and always builds the bundle, even for hard proof, because the Judge cites the hard-proof metadata excerpt from it. If the bundle did not admit that excerpt (budget), the hard-proof verdict has no citations but stays malicious.
- **The Devil's Advocate role depends only on the Hunter's verdict.** Whether the Hunter's claim was proven does not change the instruction.
- **Verdict "stage".** Stage 1 fallbacks inside a Stage 2 run are labelled `stage1`.

## Group 15: X-Ray Card limits
- **"Could not be checked" has no label of its own.** The card prints "Could not be checked (unscanned)" for the `unscanned` verdict. The JSON still says `unscanned`.
- **A card shows only evidence-backed findings.** A finding needs a place and a quote. A signal with an empty quote, an excerpt with no code line, or a citation of an excerpt that does not exist is left out, and a note says how many. The Judge's free-text reasons are not printed as findings, because they carry no place; only the notes the Judge adds on purpose (coverage cap, AI-injection cap) appear as notes.
- **A code quote is one line, and a cut quote ends with `…`.** The quote of a cited excerpt is its first code line, at most 160 characters. A line longer than that is cut and ends with `…`. A text with several lines keeps its first line and ends with `…`. So a quote without `…` is the whole line, and a quote with `…` is not complete. The first line is not always the line that matched; the place (file and line range) is.
- **A signal's own text may already be cut.** Stage 1 keeps at most 200 characters of a match, from the column where the match starts; a cut end is marked with `…`. Text before the match column is left out without a marker. The card cuts every quote to 160 characters and marks it, so such a quote is always shown with `…`.
- **A quote from a several-line excerpt ends with `…`.** The card shows only the first code line of a cited excerpt; when the excerpt has more code lines, the quote ends with `…`.
- **The place of an excerpt finding is the excerpt's line range**, not the single matching line. A finding from a located signal shows the exact line.
- **Everyday wording covers only the known signal types.** An unknown type is shown as "was flagged as <type>". A cited excerpt that no signal explains is described as "has code that was flagged for review".
- **At most 10 findings are printed.** The text says how many more exist; the JSON keeps all of them.
- **The summary names at most two kinds of behavior.** More are in the findings list.
- **The debate summary shows only quoted arguments.** A Hunter or Devil's Advocate reason counts only if it quotes an excerpt that agent cited. Without a bundle, every argument is shown as "unproven". The summary uses the first backed reason; the others are not shown.
- **Checks that did not run are listed, and block "clean".** The caller passes them as `skipped_checks`. A clean verdict with any skipped check, or with no malicious-list result, is printed as "could not be checked". Any unread file also makes the Judge's verdict "could not be checked"; the summary names the first one, and "Files not read" lists all of them.
- **A missing malicious-list result is "could not be checked".** `render_card` treats `malicious_list=None` as "the check was not run". The pipeline (group 16) now runs the malicious-list check and passes its result on every path, including unreadable archives and reused results.
- **`malicious_list_info` reads the saved copy only.** Its age is the age of the saved copy at card time. A refresh that failed shows as an old copy, marked "out of date" when it is older than `MALICIOUS_LIST_MAX_AGE_S`. The card does not say why the refresh failed.
- **An `unscanned` card prints coverage lines when the verdict has a coverage object.** The spec says an unscanned card has none, which is true for archives that could not be read. A verdict that the Judge made `unscanned` ("could not be checked") keeps its coverage object, so the card shows how much was covered.
- **The plain text is English only**, and the "AI unavailable — Stage 1 only" notice uses an em dash that some terminals may not show.

## Group 16: pipeline, saving and cache limits
- **The cache saves analysis, not the download.** Both archives are always downloaded and checked against their published hash. A reused result skips the Stage 1 checks, the AI calls and the Judge. The design's "skip the download when the hash is unchanged" is not done.
- **Hard proof in the cache is a stored flag.** A saved verdict records whether it came from hard proof (migration 003). Rows saved before that migration have no flag; if hard proof appears for such a version, it is scanned again, even if its saved verdict was already malicious from the same hard proof.
- **A reused result is not fully re-checked.** Only the malicious list and campaign memory are checked again (as the spec asks). Identity checks (Evil Twin, name collision), the popular-extensions list and the Marketplace are not run again, so a copy that becomes suspicious later is found only when the archive, the rules or a threshold changes.
- **Results that were not fully checked are never reused.** A saved "could not be checked", a card with skipped checks, and a result where the AI failed are analyzed again on every scan. This costs time and AI calls, and it is intended.
- **A reused card is rebuilt, not copied.** It gets a fresh malicious-list result (source and age) and is rebuilt from the saved verdict, signals and bundle. The debate text and the "AI unavailable" flag come from the saved card, because the Hunter and Devil's Advocate answers are not stored.
- **The verdict table has no note column.** `stage1_signals_note` is read back from the saved card. A verdict saved without a card loads with an empty note.
- **Saving is not one transaction.** Signals, bundle, verdict, card and hash are saved one after another, each atomically. A crash in between can leave a version with some of them. The cache then sees a missing card and scans again.
- **An unreadable or unscannable archive gets only the malicious-list check.** Campaign memory and the other Stage 1 checks do not run on it. If the extension is on the malicious list the verdict is malicious; otherwise it is "could not be checked".
- **With no saved malicious list and no network, nothing is "clean".** The first scan without a network connection is "could not be checked" (or suspicious/malicious if findings exist). An old saved copy is used when a refresh fails; the card shows its age and marks it out of date, and a "not listed" answer from it is "could not be checked".
- **The malicious list is refreshed on every scan** (the refresh itself is skipped while the copy is younger than `MALICIOUS_LIST_MAX_AGE_S`). A failed refresh is not an error. The card does not say why it failed.
- **Hard proof still builds a GulyabaniGrimoire.** The Judge cites the hard-proof excerpt from it. If that excerpt did not fit the size limit, the verdict is still malicious, with fewer citations.
- **An AI failure is not an error.** Timeouts, bad answers, provider failures and refused data markers give the Stage 1 result with the notice "AI unavailable — Stage 1 only". A missing or unknown provider or model name is an error (`ConfigError`) and stops the scan with exit code 1.
- **LLM variables are checked only when Stage 2 will run.** A scan with only low signals, with hard proof, or with `--no-ai` never checks them. A scan whose signals later turn out to need the AI fails with `ConfigError` after Stage 1 work was done (nothing is saved in that case).
- **Error messages quote the lower-level text.** A network error shows the address and the HTTP status that failed. Messages hold no stack trace and no secret value.
- **The pipeline does not lock the database.** Two scans at the same time rely on SQLite's own locking and may fail with a database error.
- **No progress output.** A scan with Stage 2 can take a while and prints nothing until it is done.

## Group 17: command line limits
- **Exit code 0 does not mean "safe".** Without `--fail-on`, the command exits 0 whenever the scan finished, including for `malicious`, `suspicious` and `could not be checked`. Read the verdict line, or the JSON, to decide. Exit code 1 means the scan itself failed.
- **`--fail-on` shares exit code 1 with real failures.** With `--fail-on malicious,suspicious,could_not_be_checked` a finished scan whose verdict is listed exits 1, the same code as a failed scan. A CI job can tell them apart only by whether a card was printed (stdout) or an `Error:` line (stderr). A wrong `--fail-on` value exits 2. `clean` cannot be listed.
- **The JSON says `could_not_be_checked`, the database says `unscanned`.** Only the CLI `--output json` and `POST /scan` map the value. A tool that reads the SQLite file directly sees `unscanned`. Contract cards (`scan-contract`) are not mapped.
- **Secret masking is by value, and short values are not masked.** Everything printed is scrubbed of the LLM key and of every environment variable whose name contains KEY, TOKEN, SECRET or PASSWORD, but only values of 8 or more characters (a shorter value would also hide ordinary text). The logging filter and the masking of AI provider errors (`config.redact_secrets`) use the same rule and the same constant (`MIN_SECRET_CHARS`), so a secret value of 1 to 7 characters is shown everywhere. A secret that is stored under another variable name is not known to the scrubber.
- **An unexpected error shows only its type.** A bug prints "The scan failed unexpectedly (TypeName)" and nothing else, so the cause has to be found by rerunning in a debugger. This is deliberate: a message from inside the program could carry a value.
- **A bad setting shows its name and the rule, not its value.**
- **Wrong options exit with code 2.** An unknown option (such as `--bogus`) is reported by Typer itself, not by the plain-language handler. Problems with the extension ID, `--output` and `--version` exit with 1.
- **The extension ID you typed is printed back in the error message.** Control characters in it are not filtered.
- **The command changes the encoding of its own output to UTF-8** (with replacement characters for anything unprintable), so the card prints on narrow consoles. A terminal that cannot show the characters will still show boxes or question marks.
- **The scan prints nothing until it finishes.** There is no progress line.
- **A trailing newline in an extension ID was accepted by an earlier check** (`$` matches before a final newline). The ID rules now use `\Z`, in both the pipeline and the ingester, and a test covers it.

## Group 18: HTTP endpoint limits
- **No login, no rate limit, no queue.** `POST /scan` lets anyone who can reach it start a scan. A scan makes outgoing requests and can spend AI credits. Run it only on a machine you control, on localhost or a private network, and never expose it to the internet as it is.
- **No server program is installed.** The project depends on FastAPI but not on a server such as Uvicorn, so `gulyabani.api:app` cannot be started yet. Adding one is a new dependency and needs your decision.
- **A scan holds one worker until it ends.** With the AI review on, this can take a while, and several scans at the same time share one SQLite database file, which may fail with a database error.
- **Status codes are my choice.** The spec names none. Bad request: 422. Extension or version not found: 404. A missing setting (`ConfigError`): 400. Open VSX or hash problems: 502. Database or migration problems and unexpected errors: 500. A finished scan is always 200, including for `malicious`, `suspicious` and `could not be checked`; read the verdict in the JSON.
- **Validation errors name the field and the rule, never the value sent.** The default FastAPI 422 body repeats the input, which could echo a secret, so it is replaced.
- **Everything returned is scrubbed of secret values** by the same rule as the command line: the LLM key and secret-looking environment variables, values of 8 or more characters only.
- **Settings are read on every request.** A changed environment is picked up without a restart, and a bad setting makes the request fail with 500.
- **No CORS setup.** A web page on another origin cannot call the endpoint from a browser.
- **The API imports the command line module** (for `load_settings`), so it needs Typer installed.

## Group 19: end-to-end test limits
- **The end-to-end runs use a fake world.** The Open VSX metadata is the recorded fixture with its identity fields changed; the archives, the malicious list and the scripted AI are synthetic. They prove the parts fit together and that the rules hold. They do not show how the tool does on real extensions, and the Open VSX and Marketplace answers were not re-recorded for these scenarios. The measurement spec covers real data.
- **The scripted AI is not a model.** In the Stage 2 runs it quotes the first excerpt that holds a chosen word and accuses it. It checks that the Judge, the card and the boundary work on well-formed answers. It says nothing about how a real model answers, how often it would say "unsure", or whether it could be tricked.
- **"Possessed" and "injection" verdicts depend on that script.** The expected verdicts in the tests (for example `malicious` for the injection scenario, where the scripted Hunter accuses and the scripted Devil's Advocate cannot rebut a tagged excerpt) follow from the scoring formula. They are not evidence that a real review would reach the same result.
- **An out-of-date malicious-list copy gives "could not be checked", not "clean".** This is a deliberate deviation from Requirement 17.5 (see "Deliberate deviations from the requirements" below).
- **Safety tests patch the calls they know about.** They fail the test if a scan starts a process, calls `eval` or `exec` with archive text, extracts an archive, creates a temporary file, or writes a file or folder outside the temporary database folder. Other ways to run code or write files (a C extension, `ctypes`, another library) are not watched. The write check covers Python's `open` and `os.mkdir`; the SQLite file is written by SQLite itself.
- **The network guard applies to the whole suite.** No test may build a real HTTP transport or connect to a non-local address. A connection to the machine itself is allowed, because asyncio opens one on Windows. A test that sets a proxy through environment variables could behave differently.
- **Property tests are counted by comment.** A check reads the test files and looks for `# Feature: core-detection-pipeline, Property N` and `@settings(max_examples=100...)`. It proves each property has a test written the planned way, not that each test is strong.
- **The oversized scenario is 2 MB, not 50 MB.** The test lowers the archive limit to 1 MB so that it stays fast. The size check is the same code.
- **A text file that cannot be read is a skipped check.** It no longer makes an extension "suspicious"; see "Deliberate deviations from the requirements" below. The coverage scenario now includes an oversized text file, and a separate test covers the unreadable-file rule.

## Old name "Evidence Bundle": what was renamed and what was kept
The concept is now called **GulyabaniGrimoire** (class `GulyabaniGrimoire`, module `gulyabani/court/gulyabani_grimoire.py`, functions `build_grimoire`, `render_grimoire`, `save_grimoire`, `load_grimoire`). These places still use the old name on purpose, because renaming them would break existing data or settings. They wait for a decision on how to keep old data working:
- **Database:** the table `evidence_bundles` and its column `bundle_json` (migration `001_initial`, `db/schema.py`, SQL in `store.py`, the design's SQL listing).
- **Setting:** `evidence_bundle_max_chars` and the environment variable `EVIDENCE_BUNDLE_MAX_CHARS` (`config.py`, `.env.example`, its error message, tests that set it).
- **Model prompts:** the words "evidence bundle" in `gulyabani/court/prompts/hunter_system.txt` and `advocate_system.txt`. They are text sent to an AI model, so changing them changes what the model reads.
- **Variable names:** local variables and parameters named `bundle` are unchanged (many hundreds of uses). Bare uses of the word "bundle" in comments and prose are unchanged unless they said "evidence bundle".

## Deliberate deviations from the requirements
These rules go against the written requirements on purpose, to keep the core rule: **if a check did not run or is degraded, the answer is "could not be checked", never "clean".** The requirements were not edited.

- **Out-of-date malicious list (Requirement 17.5).** The requirement says to use a stale saved copy when the refresh fails and to record only a warning. Gulyabani still uses the old copy, but treats the check as degraded. If the saved copy is older than `MALICIOUS_LIST_MAX_AGE_S` and the extension is not in it, the card is "Could not be checked (unscanned)" with the reason "the malicious list copy is out of date", and the check is listed under "Could not be checked". If the extension is in the old copy, that match is a finding like any other (malicious, confidence 1.0). If other findings exist they decide the verdict, and the out-of-date line is listed beside them. A result like this is never reused from the cache, so the next scan tries again. Consequence: while Open VSX cannot be reached for longer than the cache age, every extension without findings shows "could not be checked".
- **A text file that cannot be read (Requirements 5.10 and 16.1).** The requirements record a low-severity `scan_error` signal. A low signal alone makes the Stage 1 mapping "suspicious" at 0.4, which would call an extension suspicious for a file nobody could read. Now the file is recorded as a skipped check ("<path> could not be read: it is not valid UTF-8 text." or "...it is larger than N bytes."). It stays a `scan_error` signal of low severity in the stored data, marked `could_not_be_checked`, and it is listed under "Could not be checked" and "Files not read". With no other findings the verdict is "could not be checked". With other findings, they decide, as before. An image or font file is not reported. A binary file gives no signal, but like every unread file it makes a would-be clean verdict "could not be checked" (Requirement 21.5b, which was updated to say so; this part is no longer a deviation).
- **Effect on severity table 16.1.** `scan_error` keeps the severity "low", but it no longer counts when the Judge looks for the highest severity.

## Contract scope (Contract Gate)
`gulyabani scan-contract PATH` and the contract X-Ray Card cover Solidity source text only. What the rules check, what they miss and which rule types are not written yet is in [contract-gate-limits.md](contract-gate-limits.md). That page is the source of truth and is not copied here. Limits of the card and the command:

- **"No findings by these rules" is not a safety result.** The card never uses the word "clean". It lists the rule types that ran and says this is a source pattern scanner, not protocol security.
- **The card's inner Verdict is a mapped value.** The card model only knows the extension words, so a contract card stores `suspicious` when there are findings and `unscanned` otherwise. The real outcome is in `contract_verdict` and in the printed label. A tool that reads only `verdict.verdict` will see "unscanned" for a contract with no findings.
- **Contract cards leave `extension_id` and `version` empty** and put the file path in `display_name`. `subject_kind` is `contract`. Extension card JSON is unchanged: the new keys are left out when `subject_kind` is `extension`.
- **A file is read as text only.** It must be UTF-8 and at most 2,000,000 bytes. Larger, unreadable or non-UTF-8 files give a "could not be checked" card (exit code 0). A path that is not a file is a plain error (exit code 1).
- **Evidence lines are shown whole, not clipped.** They are verbatim, including indentation. The command masks secret-looking environment values in its output, so a source line that contains such a value would show `[REDACTED]` there.
- **One file per command.** There is no directory scan, no caching and no storage of contract cards.
- **No AI and no Judge.** Contract verdicts come only from the rules. There is no malicious-list check, so the card has no list line.

## Local MCP server
- **Offline only, Stage 1 only.** `python -m gulyabani.mcp_server` never uses the network or an AI model, so its scans can never be "clean": the network checks are always skipped. Details: [mcp-server.md](mcp-server.md).
- **Hand-written protocol.** Only `initialize`, `ping`, `tools/list`, `tools/call` and the `initialized` notification are supported; batches, resources, prompts and cancellation are not. It was tested with handler-level tests, not with a real MCP client.

## What the numbers do not show

- Results on the test set describe that set, not all of Open VSX.
- Lead-time claims count only detections confirmed by an independent source, and they depend on when that source recorded them.
- Every figure in the README carries a label: **Proven**, **Measured** or **Estimated**, and states how to reproduce it.

_This page will be updated whenever a measurement shows a limit that is not listed here._
