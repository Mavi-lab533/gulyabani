# Contract Gate: second round of rule changes (ruleset 12 candidates)

This round followed the first one (`contract-gate-changes-1.md`). Its goal was the 34
known-bad contracts the first round still missed. **Every number below comes from files that
were read to write these rules, so they describe a development set, not independent proof.**

## What changed

| Rule | Change |
| --- | --- |
| `unchecked_call` | Also recognises the pre-0.5 spelling `target.call.value(x)(data)` and `.call.gas(...)`. |
| `reentrancy` | Same old call spelling counts as an external call. |
| `access_control` | `change`, `update`, `new` and `replace` now count as owner-change verbs. A function that stores `msg.sender` in an owner/admin/controller/minter variable without a check is high (the wrong-constructor-name takeover). Real constructors, exact-case legacy constructors, initializer-style modifiers and `initialize` are skipped. |
| `denial_of_service` (new, 15th rule) | `require(x.send(...))` / `call` to someone other than the caller or a trusted fixed address is medium (likely). `.transfer` to another party inside a loop is medium (uncertain). |

## Before and after (Contract Gate, no AI, same manifest of 161 files)

| Set | Measure | Before | After |
| --- | --- | --- | --- |
| SmartBugs Curated, known bad (143) | at least one medium/high finding | 109 | 133 |
| OpenZeppelin v5.7.0, known good (18) | at least one medium/high finding | 0 | 0 |

No known-bad contract that was flagged before was lost. Runs: `run-20261129T184349Z-noai`
(before) and `run-20261129T185404Z-noai` (after).

## Third step: the last 10 known-bad contracts

Each of the 10 files left over was read and a narrow rule was written for the shape it shows. The rules
were written from those very files, so the 143 of 143 below is a development result by construction.

| Rule | Change |
| --- | --- |
| `uninitialized_storage` (new, 16th) | A local struct with no `memory`/`storage` and no value, in a pre-0.5 contract. High when a member is assigned. |
| `time_dependence` (new, 17th) | `block.timestamp` / `now` compared with a fixed Unix time (ten digits or more). Medium, uncertain. |
| `front_running` | `sha3` and `sha256` count as hashes in the "reward for a hash answer" shape; `approve` that overwrites the allowance with no zero check and no `increaseAllowance`; a payout of a plain state variable that another externally callable function writes. |
| `denial_of_service` | A storage array cleared (`= new T[](0)`, `delete`, `length = 0`) while a function with no access check can grow it. Constructors are skipped. |
| `arithmetic` | `array.length--` / `-=` before 0.6 with no real `length > 0` check; a raw `*` in an externally callable function of a pre-0.8 file that has SafeMath and no `c / a == b` check. |

| Set | Measure | Round 1 | After step 2 | After step 3 |
| --- | --- | --- | --- | --- |
| SmartBugs Curated, known bad (143) | at least one medium/high finding | 109 | 133 | **143** |
| OpenZeppelin v5.7.0, known good (18) | at least one medium/high finding | 0 | 0 | **0** |

Run: `run-20261129T192957Z-noai`. No known-bad contract flagged before was lost. The OpenZeppelin files still
carry 31 low arithmetic and 2 low access_control observations, none of them medium or high.

## What this does not show

- All 161 files were read while the rules were written or changed. Nothing here says how often these rules
  fire on code nobody looked at. The known-good side is only 18 library files from one project.
- Two of the new medium findings flag shapes that are common in correct code: an `approve` that overwrites the
  allowance (almost every ERC-20 written before 2018), and a hard-coded end date. Both are reported as uncertain
  so a reader can dismiss them. Expect them on an unseen set of known-good contracts.
- The Contract Gate reports findings; it never states that a contract is safe.

## Correction (2026-11-30)

The "143" above counts files with at least one medium or high finding at the time of that run. After the false-alarm fixes described in `contract-gate-independent-set.md`, 142 of the 143 files have one; the last, `front_running/ERC20.sol`, keeps a low note only, because the ERC-20 `approve` overwrite was lowered from medium to low. Every one of the 143 still has some finding.
