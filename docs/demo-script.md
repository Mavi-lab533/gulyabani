# Demo video script (final cut, 2:08)

Video: https://youtu.be/KrHamIF2eMo (public on YouTube, 2:08, under the 3:00 limit).

Rules for the video: nothing is shown that was not run. Every screen is marked LIVE (computed on camera) or RECORDED (replayed from a saved run), as in the README. Extensions and contracts shown as demos are made up, harmless text. The voice is TTSMaker's free voice no. 96, normal speed; its terms (https://ttsmaker.com/terms-of-service, read 2026-12-01) allow commercial use of the generated audio in public videos without attribution. The same text is shown as captions (`docs/demo-captions.srt`, timed to the final voice track). No music. Lines in [brackets] are what is on screen.

One idea, said again at the end: **Read before you install.** One picture: the X-Ray Card (the verdict, what to do, the exact lines). One example: a made-up extension called "Stealth Sync".

## 0:00 - 0:13 The problem

Voice: "You are about to install an extension. It has a good name. But what is inside? You cannot read the code. Nobody does. Once it is installed, it runs on your computer."

[On screen: an illustration of a made-up "Stealth Sync" listing with an Install button; then a blurred code panel, "What is inside? Nobody reads it."; then "It runs on your computer."]

## 0:13 - 0:15 The line

Voice: "Read before you install."

## 0:15 - 0:26 The idea

Voice: "Gulyabani reads it first. It never runs the code. It gives you one plain card. The verdict. What to do. And the exact lines as proof."

[On screen: the mascot and the three parts of the card, lit one at a time.]

## 0:26 - 0:43 A demo extension (RECORDED)

Voice: "Here is a demo extension. Verdict: suspicious. Why? Line three reads a wallet secret. Line four talks to a raw IP address. Line five starts another program. Three lines. You can check each one yourself."

[On screen: the recorded card page for the made-up extension (https://mavi-lab533.github.io/gulyabani/ui/extension/2); the verdict, then evidence lines 3, 4 and 5 highlighted as they are spoken.]

## 0:43 - 0:52 A real extension (LIVE)

Voice: "Now a real extension, scanned live. Verdict: clean. Nothing suspicious was found, and the card says what it could not check."

[On screen: terminal, `gulyabani scan usernamehw.errorlens --no-ai` (Error Lens 3.30.0); the Verdict line, then the note about what was not checked.]

## 0:52 - 1:03 Smart contracts (LIVE)

Voice: "The same card works for smart contracts. This demo contract uses tx.origin to decide who the owner is. Line thirteen. In plain words."

[On screen: terminal, `gulyabani scan-contract` on a made-up demo contract; the finding, line 13, and the plain-words sentence.]

## 1:03 - 1:30 Why trust it

Voice: "Why trust it? First, fixed rules, no AI. Same answer every time. When the rules are unsure, an AI court argues both sides. A hunter says dangerous. A devil's advocate says safe. A fixed judge decides. And one rule keeps it honest: an AI can raise a verdict. It can never lower one. If something cannot be checked, the card says so. It never says clean by guessing."

[On screen: the architecture in steps (rules, court, judge); the rule card; then a RECORDED run of the AI court on the same demo contract with the long model wait cut, showing the court summary and the "What this check did not look at" block.]

## 1:30 - 1:37 Measured on real code

Voice: "We tested it on more than a thousand real extensions and contracts, and we publish every false alarm."

[On screen: "1,061 real files scanned: 946 extensions from Open VSX, 115 contracts from four open-source projects", then "Every false alarm. Listed in the repository, next to the numbers." The figures come from `docs/live-window-review.md` and `docs/contract-gate-independent-set.md`.]

## 1:37 - 2:02 Built with Kiro

Voice: "Built with Kiro. Specs planned the work. Steering files kept the rules the same in every session. Hooks and agents checked the result. A Kiro power adds Gulyabani to your own Kiro in one step. Here is that step. One command: kiro-setup. It shows exactly what it would write, before it writes anything. Gulyabani is open source and free to use."

[On screen: the four Kiro parts lit one at a time; then a LIVE terminal run of the kiro-setup dry run (it writes nothing); then "Open source. Free to use."]

## 2:02 - 2:08 Close

Voice: "Gulyabani. Read before you install."

[On screen: the app icon, the repository address and the demo site address, and the four mascot poses (scanning, clean, suspicious, malicious).]

## Notes

- A real extension is only shown as clean for the parts that were read. The card says "this is not a guarantee", and the video says what could not be checked.
- The tool reads files as text and never runs them. The demo fixtures are made up and never deployed.
