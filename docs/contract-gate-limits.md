# Contract Gate: what it does and does not cover

The Contract Gate reads Solidity files as **text**. It never compiles or runs
anything. It is a pattern-based reviewer, not a proof of safety.

## What a result means

| Verdict | Meaning |
| --- | --- |
| `findings` | At least one rule fired. Each finding quotes the source line(s) it is based on. |
| `no_findings_by_these_rules` | The listed rules ran and fired nothing. **This is not "clean" and not "safe".** |
| `could_not_be_checked` | The file was empty, unreadable, too large, not parseable, or the rules failed. Nothing can be concluded. |

Each finding has a severity (`high`, `medium`, `low`) and a confidence:
`likely` means the rule saw the dangerous shape itself; `uncertain` means a
human has to verify something the rule cannot see.

## Rules and their known limits

### access_control (sensitive function without a caller check)
Catches externally callable functions with sensitive names (withdraw, mint,
pause, upgrade, set-owner/fee/price, ...) that have neither an access modifier
nor a comparison of `msg.sender` in the body. `msg.sender != address(0)` is not
accepted as an access check; comments and strings are ignored.
Misses: sensitive functions with innocent names; a modifier named `only...`
that does not actually check (it is trusted by name); access control in
inherited contracts defined in other files; assembly.

### unlimited_approval (unlimited or non-expiring authorization)
Catches `approve`-style calls with a maximum value (literal, old spellings, or
a name assigned one in the same file), `setApprovalForAll(..., true)`, and
signed-authorization functions with no deadline/expiry/nonce or with an unused
deadline. Misses: maximum values built at run time or imported from another
file; a deadline that is used but compared wrongly; approvals in assembly.
Out of reach by design: wallet-level delegation such as the EIP-7702
authorizations in the October 2026 Binance incident is a different mechanism
and cannot be seen from contract source.

### reentrancy (state changed after an external call)
Catches a low-level `.call` followed, in the same function, by a write to a
contract-level variable, when the function has no reentrancy-guard modifier.
Misses: cross-function, cross-contract and read-only reentrancy; calls through
interfaces or token hooks; state written by an internal function called after
the external call; hand-made locks (reported, a human must confirm).
`.transfer` and `.send` are deliberately not treated as reentrancy vectors.

### unchecked_call (result of a low-level call ignored)
Catches `.call`, `.delegatecall`, `.staticcall`, `.send` whose success flag is
discarded or never used afterwards. Misses: a flag that is mentioned but not
acted on; assembly `call(...)`. `.send` on a user-defined object is reported as
uncertain.

### delegatecall (target is not fixed)
Catches `.delegatecall` to a target taken from a parameter or `msg.*`
(high), or from a mutable variable (medium, uncertain). `constant` and
`immutable` targets are not reported. Misses: who may change a mutable target
(it is always reported as uncertain); assembly; storage-layout clashes.

### tx_origin (tx.origin used for authorization)
Catches every use of `tx.origin`: compared with something other than
`msg.sender` (high), compared with `msg.sender` (low), anything else (medium,
uncertain). Misses: `tx.origin` copied into a variable that is checked later
(the copy is reported as uncertain); assembly `origin()`.

## Limits that apply to every rule
- Only Solidity source is read; bytecode and other languages are not.
- Variables inherited from another file are unknown to the parser.
- The parser is textual, so unusual formatting or very old syntax can confuse
  it. When a file cannot be parsed at all the verdict is `could_not_be_checked`.
- Six planned rules are not written yet: integer overflow and unchecked math,
  randomness sources, front-running, self-destruct abuse, oracle manipulation,
  fallback abuse. Their absence is a coverage gap, not a statement that those
  problems are absent.
