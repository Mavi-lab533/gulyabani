# Contract Gate changes after the first AI measurement

## Why

The first AI run on the contract set (161 files, Meta Model API, `muse-spark-1.3`) showed that the AI
court changed no verdict, which is by design: the AI may raise a verdict, never lower it. It also showed
a problem in the rules themselves. Of the 18 known-good OpenZeppelin Contracts v5.7.0 files, 8 carried a
medium or high finding:

- `arithmetic` "Arithmetic inside an unchecked block" was always **medium**. OpenZeppelin uses `unchecked`
  on purpose, with the bounds proven in the same function. `Math.sol` alone produced 16 of these.
- `access_control` raised **high** on the ERC-4626 `mint` and `withdraw` entry points. They look open
  because the caller check lives in the internal `_deposit` and `_withdraw` functions.

Because the AI cannot lower a verdict, a false alarm from a rule stays a false alarm. The rule is where
the fix belongs.

## What changed

1. An unchecked block is **medium** only when the function can be called from outside, changes state and
   has no comparison guard (`require`, `assert`, `if` with a comparison) above or inside the block.
   A block in a pure or view function, in an internal or private function, or with such a guard is a
   **low** observation. It is still listed on the card.
2. A sensitive function that acts for someone (it has an `owner`, `from` or `receiver` parameter) and passes
   the caller to an internal `_function` is **low**, not high. A bare `_mint(msg.sender, amount)`, a
   `withdraw()` that pays `msg.sender`, and a `withdraw(...)` that never passes the caller on stay **high**.

## Numbers

Measured with the rules only (AI off), on the frozen 161-file contract manifest, same files before and
after. "Flagged" means at least one medium or high finding:

| Set | Before | After |
| --- | --- | --- |
| OpenZeppelin v5.7.0, 18 known-good files, flagged | 8 of 18 | 0 of 18 |
| SmartBugs Curated, 143 known-bad files, flagged | 109 of 143 | 109 of 143 |

No known-bad file lost its medium or high finding: the same 109 files are flagged as before. 34 known-bad
files are still not flagged (29 with no finding at all, 5 with low findings only). Those are real misses
that the rules still have. The whole test suite passes (2982 tests). The runs are in `measurements/`
(`run-20261129T140534Z-noai.jsonl` before, `run-20261129T184349Z-noai.jsonl` after).

## Limits of this evidence

- The 18 OpenZeppelin files were read to make this change. They are now a **development set**, not an
  independent proof. A fresh known-good contract set that nobody has read is needed for that.
- A comparison guard is not checked against the arithmetic. Any comparison above the block lowers it
  to low, so an attacker can imitate the shape. The same is true for the caller-bound shape.
- Overflow hidden in an internal or private function is now only a low observation.
