# Demo video script (target: 2:50, hard limit: under 3:00)

Rules for the video: nothing is shown that was not run. Every screen is marked LIVE (computed on camera) or RECORDED (replayed from a saved run), as in the README. No number is spoken unless it is in `measurements/`. Lines in [brackets] are what is on screen. The voice is TTSMaker's free voice no. 96 (2560 - Gary, US male), speed 1.0; its terms (https://ttsmaker.com/terms-of-service, read 2026-12-01) allow commercial use of the generated audio in public videos without attribution. The same text is shown as captions (`docs/demo-captions.srt`, timed to the final voice track). No music.

## 0:15 - 0:35 The problem and the idea

Voice: "An extension says it is a color theme, and its code reads your SSH keys. Gulyabani is a guard that opens the box and compares the label with the contents, and tells you what it found, line by line, in words anyone can read. It never runs the extension."

[On screen: the architecture diagram, two gates (extension, contract) feeding one court.]

## 0:35 - 1:10 Extension Gate, LIVE

[Terminal: `uv run gulyabani scan <id>` on one real extension, then on a harmless demo fixture that imitates the shape of an attack.]

Voice: "This is a card. The verdict, one plain sentence of why, what to do, and the exact lines. If it cannot read something, it says 'could not be checked'. It never calls that clean."

## 1:10 - 1:30 Contract Gate, LIVE

[Terminal: `uv run gulyabani scan-contract` on a small contract with a known flaw.]

Voice: "The same guard reads Solidity as text. Seventeen rules, each with its own plain-words sentence. Same card, same evidence."

## 1:30 - 1:55 The court

[On screen: Hunter and Devil's Advocate quoting numbered excerpts; Judge dropping a claim with a missing quote.]

Voice: "When Stage 1 finds something worth arguing about, two AI agents argue. They may only quote lines that exist. A deterministic Judge decides, and an AI answer can never lower what the code found."

## 1:55 - 2:20 How Kiro was used

[On screen: the `.kiro` folder in the Kiro IDE (steering, specs, hooks, agents, skills, workflow), then `gulyabani kiro-setup --dry-run` in a terminal.]

Voice: "I built it spec first in Kiro. Steering files hold the honesty rules. Hooks check every save. Kiro CLI ran a read-only audit of the code. A Kiro Crew job reviews scan results every six hours. A Kiro Power installs the guard, and kiro-setup writes the Kiro files into your project."

## 2:20 - 2:45 The honest numbers (RECORDED)

[On screen: `docs/contract-gate-independent-set.md`, the table with the first result.]

Voice: "I measured it on code I had not read: 115 files from Solmate, Uniswap and Aave. The first scan flagged 18 of 115, 15.7 percent. That is the honest false-alarm figure. I fixed the shapes behind it and wrote down that the new number is a development number. A security tool should be judged by what it misses and how honestly it says so."

## 2:45 - 2:50 Close

Voice: "Gulyabani. The ghoul that guards your AI code editor. Built with Kiro."

[On screen: repository address.]

## Before recording

- Check each number against `measurements/` on the day of recording.
- Use only the harmless fixtures for the attack-shaped demo, never real malware.
- [PENDING] Add one line with the live-window result only if it is confirmed by hand and reported to the registry's security team first.
