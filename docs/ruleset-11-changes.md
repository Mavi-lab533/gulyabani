# Ruleset 11: what changed and why

Ruleset 11 collects the rule changes made after the live-window review and the Kiro CLI audit (2026-11-30).
Results that carry ruleset "10" in `measurements/` were made before these changes; the live-window runs
`run-20261130T081907Z-noai.jsonl` and `run-20261130T101533Z-noai.jsonl` both say "10" although the second one was
made after the first three changes below (the version number was not raised at that time, which was our mistake).
The git history of the three files shows the exact difference.

## From the live-window review ([live-window-review.md](live-window-review.md))

1. **Wallet secret with outbound address:** `private key`, `keystore` and `mnemonic` count only when the same file
   shows a wallet context.
2. **AI injection:** "AI reviewer" counts only when it is addressed ("to the AI reviewer").
3. **Disguised file:** a native program is disguised only under a name that claims an image, font or text type.

These were tuned on the live window, so that window is a development set.

## From the audit triage ([kiro-cli-audit.md](kiro-cli-audit.md))

4. **4a, the manifest's own hosts:** a host named in `repository` or `homepage` is exempt from the Possession
   check only if the earlier version's manifest already named it. A new version can no longer exempt its own server by
   writing it there.
5. **4b, a copied display name:** the same display name no longer clears an Evil Twin. The same repository link still
   does, because a different owner behind that link is caught by the GitHub owner check.

Both 4a and 4b can raise more findings on legitimate extensions that change their homepage or fork a Marketplace
extension under the same name. That is intended; the signal is medium, and the card shows the evidence.

## Not measured

The effect of changes 4 and 5 on the live window has not been measured. Doing so would need a fresh window.
