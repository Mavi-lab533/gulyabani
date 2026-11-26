# Two gates, one court

Gulyabani has two gates. Both turn what they find into the same evidence shape, both feed the
GulyabaniGrimoire, and both are decided by the same kind of court: the Hunter proposes, the Devil's
Advocate rebuts, and the Judge (deterministic code, never an AI model) decides.

| | Extension Gate | Contract Gate |
| --- | --- | --- |
| Command | `gulyabani scan <namespace>.<name>` | `gulyabani scan-contract <file.sol or folder>` |
| HTTP | `POST /scan` | `POST /scan/contract`, `GET /contracts` |
| Reads | an Open VSX archive, in memory | Solidity source, as text |
| Stage 1 | static rules, AI-injection scan, identity, possession, campaign memory, malicious list | fourteen text rules and the correlation layer |
| Card `gate` | `extension` | `contract` |
| Verdict words | malicious, suspicious, clean, could not be checked | findings, no findings by these rules, could not be checked |
| Stored in | `xray_cards` (one row per version) | `contract_cards` (one row per scan) |

## How both gates feed the court

1. **Stage 1 finds evidence.** Every finding carries a file, a line (or line range) and a verbatim quote.
   A contract finding is turned into the same `Signal` shape as an extension signal
   (`gulyabani/contract_evidence.py`).
2. **The GulyabaniGrimoire shows only the evidence.** Numbered excerpts of the real lines around each
   finding, within a fixed character budget. Text inside the extension or contract is data, never an
   instruction. Lines that talk to an AI reviewer are tagged as red flags in both gates.
3. **The court argues.** The Hunter and the Devil's Advocate see only the Grimoire, between nonce markers,
   through the one AI adapter. Every claim must cite an excerpt that exists and quote it verbatim.
4. **The Judge decides.** A claim without a verbatim quote is dropped. Quoting text that claims the code is
   harmless never proves anything.

Both gates have a deterministic floor: **the deterministic result is never lowered by an AI answer**.
AI interprets, code decides.

- For an extension (since Group 27b), the Judge weighs the proven claims into a verdict, but the verdict
  can never fall below what the Stage 1 checks produced, and no Stage 1 finding leaves the card. Two
  agents who both answer "clean" on a Stage 1 signal give `suspicious` with the note "AI reviewers judged
  these Stage 1 signals benign. They stay listed because AI cannot lower deterministic checks." The AI may
  still raise a verdict, up to `malicious`.
- For a contract, the AI side can only raise a finding's severity by one step or add an `ai_proposed`
  finding (low, uncertain) with a verbatim quote. It can never lower or remove a finding, and a contract
  card is never "malicious". No free text written by the AI reaches a contract card.

Both gates use the same check in tests: `gulyabani/never_lower.py`. The two courts still differ in what
the AI may raise to. The false-alarm rate of the Stage 1 checks is not measured yet.

When the court does not review flagged lines, the card always says so ("AI court skipped: ..." with the
reason: `--no-ai`, no model configured, or the AI call failed).

## The bridge between them

An extension scan lists hard-coded EVM addresses and wallet words (private key, seed phrase, mnemonic,
keystore, `eth_sendTransaction`, `approve(`, `setApprovalForAll`) under **"Chain references
(informational)"**, with file, line and quote. They are not findings. Only one combination raises a
finding: a file that names wallet secrets and also has a raw-IP or tunnel signal. This rule is narrow
on purpose and does not catch every way to steal a wallet.

`gulyabani scan <id> --contract-source <file.sol>` scans a contract source you supply with the Contract
Gate and attaches its card to the extension card. **Gulyabani never resolves an address on any chain.**
It does not contact nodes, explorers or registries, so it cannot tell which contract an address points
to. You have to supply the matching source.

**`--fail-on` and the attached card.** With `--contract-source`, `gulyabani scan --fail-on ...` exits with
code 1 when either the extension verdict or the mapped contract verdict is in the list. The mapping is
fixed:

| Attached contract card | Counts as `--fail-on` value |
| --- | --- |
| `findings` | `suspicious` |
| `could_not_be_checked` | `could_not_be_checked` |
| `no_findings_by_these_rules` | nothing |

No contract result ever counts as `malicious`. The card still shows both verdicts separately, and the
extension verdict itself is not changed.

## What each gate can and cannot see

- **The Extension Gate** sees the files inside one extension version and its registry facts. It does not
  run the extension and cannot see what a server sends it later.
- **The Contract Gate** sees one Solidity source text. It does not compile, deploy or run it, and cannot
  see bytecode, other files, inherited contracts it was not given, or the chain's state.
- **Neither gate** can see key compromise, infrastructure compromise, abuse of a signing service, or
  account takeover through delegation. A contract whose source looks fine can still be drained by
  whoever holds its admin key. An extension can be clean in every version Gulyabani read and still be
  replaced by a bad one tomorrow.

Details: [what-it-does-not-cover.md](what-it-does-not-cover.md) and
[contract-gate-limits.md](contract-gate-limits.md). Public incidents of the same classes, with what
Gulyabani's own fixtures do and do not show: [documented-incidents.md](documented-incidents.md).
Stored cards of both gates can be read in the read-only web UI: run `uv run gulyabani serve` and open
`http://127.0.0.1:8000/ui`. The UI has no login and listens only on this computer. Details: [web-ui.md](web-ui.md).
