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

## Still missed (10 of 143)

arbitrary_location_write_simple, BECToken (raw `*` overflow), dos_address, dos_number,
dos_simple (gas-only loops), front_running ERC20 / FindThisHash /
eth_tx_order_dependence_minimal, name_registrar (uninitialized storage pointer),
timed_crowdsale. These need rules that are not written yet.

## Limits of this evidence

- The 143 SmartBugs files and 18 OpenZeppelin files were inspected while writing the rules.
  A fresh set of known-good contracts, never read during development, is needed before any
  claim about false alarms on unseen code.
- The Contract Gate reports findings; it never states that a contract is safe.
