# Contract Gate on an independent known-good set (round 1)

This page records a measurement on code that no rule was written against. It is the first
independent evidence on false alarms for the Contract Gate. Read the caveat at the end.

## What was scanned

115 production contract files from four well-known open-source projects, picked by a rule that
was fixed before the first scan: every `.sol` file under `src/` (Solmate) or `contracts/` (the
others), without any path containing `test`, `mock` or `interface`, any file name containing
`mock` or `test`, and interface files (`I` + capital letter). Nobody read these files before the
first scan.

| Project | Commit |
| --- | --- |
| transmissions11/solmate | 89365b880c4f3c786bdd453d4b8e8fe410344a69 |
| Uniswap/v2-core | 6a9e7c97860676e0992f22a49665760444c1cdf5 |
| Uniswap/v3-core | 5ea68a77cb541c6b3812df783be71ba8c081e25f |
| aave/aave-v3-core | 782f51917056a53a2c228701058a6c3fb233684a |

The first-scan result per file is in `measurements/independent-contracts-round1.json`.

## Result before any rule was changed

18 of 115 files (15.7%) had at least one medium or high finding. 73 files had no finding, one
could not be checked. These projects are widely used, so each finding here is either a false
alarm or a design choice that a reader would need to weigh.

## What the 18 files turned out to be

| Class | Files | What we did |
| --- | --- | --- |
| Library functions that are `external` and have no caller check, because the contract that delegates to them owns the check | Aave logic libraries | Now a low, uncertain note |
| User-facing functions that take the payment from the caller, or only touch the caller's own balance (mint/burn on a pair, deposit) | Uniswap v2, Aave, Solmate | Now a low, uncertain note |
| Proxy admin functions guarded by an `ifAdmin` style modifier | Aave proxies | `ifAdmin` / `ifOwner` now count as access modifiers |
| Setup-time `delegatecall` to an argument in a constructor, or behind a one-time guard | Aave proxies | Constructor: quiet. One-time guard: medium, uncertain (whoever calls first picks the target) |
| `delegatecall` to an argument from a privileged caller only | Aave proxies | Medium, uncertain |
| `% 2**32` or `% type(uintN).max` read as block randomness | Uniswap v3 | Not randomness any more; `% 6` style still high |
| Packed `permit` arguments where a deadline may be inside | Uniswap | Low, uncertain note |
| `LowGasSafeMath` not recognised as SafeMath | Uniswap v3 | Any `...SafeMath` name counts |
| ERC-20 `approve` that overwrites an allowance | Solmate, Uniswap v2 | Low, uncertain: this is a trait of the ERC-20 standard itself |

## Result after the rule changes

8 of 115 files (7.0%) are still flagged. We left these alone on purpose, because the findings are
fair things to look at:

- Solmate `ERC20.sol`: unchecked additions in `transfer`; the safety argument is in a comment
  and the rule cannot read it. Medium, uncertain.
- Uniswap v3 `UniswapV3Pool.sol`: deliberate unchecked and old-style arithmetic, combined with a
  state-changing function. Medium, uncertain.
- Four Aave proxy files: a `fallback` that forwards to another contract and a `delegatecall` to
  an address kept in storage. This is what a proxy is. A reader should check who can change the
  address.
- Aave `Pool.sol`: `mintToTreasury` can be called by anyone. By design (it only moves fees that
  already belong to the treasury), but the rule cannot know that.
- Aave `AaveOracle.sol`: reads `latestAnswer()` without a freshness check. A fair note.

## Did the changes cost us anything?

On the earlier sets, one thing was lost and the rest held: 142 of 143 known-bad contracts still have a medium or high finding (143 of 143 still have some finding). The one that dropped is SmartBugs `front_running/ERC20.sol`: its only finding is the ERC-20 `approve` overwrite, which we lowered from medium to low because Solmate and Uniswap code has the same trait. The 18
OpenZeppelin files still have 0 medium or high findings (9 of them carry low findings, as
before), and 369 tests pass. Ten new tests (`test_contract_gate_ruleset13.py`) each pair a case
that must stay quiet or low with a twin that must still be reported.

## Caveat

Because we read these 18 findings and changed rules after them, this set is now a development
set. The 7.0% is a number we tuned toward, not independent evidence. The 15.7% before any change
is the honest independent figure. A new, unseen set is needed for the next independent number.
