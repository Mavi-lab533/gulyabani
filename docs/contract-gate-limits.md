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
pause, upgrade, set/change/update/new owner, fee, price, ...), and any function that
stores `msg.sender` in an owner-like variable (the old wrong-constructor-name bug), that have neither an access modifier
nor a comparison of `msg.sender` in the body. `msg.sender != address(0)` is not
accepted as an access check; comments and strings are ignored. A function that
acts for someone (it has an `owner`, `from` or `receiver` parameter) and passes
the caller, directly or through a typed local, to an internal `_function` is
reported only as low: the check usually lives in that internal function (the
ERC-4626 entry points). A bare `_mint(msg.sender, amount)` is still high.
Misses: a caller-bound shape that is imitated (the same lines with an internal
function that checks nothing look the same here); sensitive functions with innocent names; a modifier named `only...`
that does not actually check (it is trusted by name); access control in
inherited contracts defined in other files; assembly.

### denial_of_service (a payment that must succeed can block everyone)
Catches `require(x.send(...))`, `assert(x.send(...))` and the same with `x.call{value: v}("")`
or `x.call.value(v)("")` where `x` is someone other than the caller (medium, likely): the
function only continues when that receiver accepts the money. Also a `.transfer(...)` to someone
other than the caller inside a `for` or `while` loop (medium, uncertain). Receivers named like a
fixed trusted address (owner, admin, treasury, wallet, beneficiary) and payments to `msg.sender`
are not reported.
Misses: loops whose only cost is gas (an unbounded or large array that is read or written);
pull-payment code that is built by hand but still needs the push to succeed; payments made
through an internal helper or an interface call. Also catches a storage array cleared with
`x = new T[](0)`, `delete x` or `x.length = 0` while a function without an access check can make it longer
(`push`, `length += n`): clearing costs gas per element, so an array anyone can grow may become impossible to
clear (medium, uncertain). Loops whose only cost is gas, with no clearing, are still missed.

### unlimited_approval (unlimited or non-expiring authorization)
Catches `approve`-style calls with a maximum value (literal, old spellings, or
a name assigned one in the same file), `setApprovalForAll(..., true)`, and
signed-authorization functions with no deadline/expiry/nonce or with an unused
deadline. Misses: maximum values built at run time or imported from another
file; a deadline that is used but compared wrongly; approvals in assembly.
Out of reach by design: wallet-level delegation (account-level
authorizations set outside any contract) is a different mechanism and cannot
be seen from contract source.

### reentrancy (state changed after an external call)
Catches a low-level `.call` followed, in the same function, by a write to a
contract-level variable, when the function has no reentrancy-guard modifier.
Misses: cross-function, cross-contract and read-only reentrancy; calls through
interfaces or token hooks; state written by an internal function called after
the external call; hand-made locks (reported, a human must confirm).
`.transfer` and `.send` are deliberately not treated as reentrancy vectors.

### unchecked_call (result of a low-level call ignored)
Catches `.call` (also the old `target.call.value(x)(data)` spelling), `.delegatecall`,
`.staticcall` and `.send` whose success flag is discarded or never used afterwards. Misses: a flag that is mentioned but not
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

### arithmetic (overflow, underflow and silent truncation)
Catches raw arithmetic in a contract whose `pragma solidity` cannot be compiled
with 0.8 or later (before 0.8 the language wraps around silently) when the file
does not use SafeMath; a raw `*` in an externally callable function of a pre-0.8 file that has SafeMath
but does not use `.mul` there and has no `c / a == b` check (medium, uncertain); `array.length--` or `-=` on a
storage array before 0.6 with no `length > 0` check (medium, likely; `0 <= length` is always true and does not
count); arithmetic inside `unchecked { }` blocks other than plain
counter increments (uncertain; medium only when the function can be called from
outside, changes state and has no comparison guard above or inside the block,
otherwise a low observation: pure and view functions, internal and private
functions, and blocks with a guard); and
narrowing casts such as `uint128(x)` of a non-literal value (low, uncertain).
Misses: a pragma range that also allows 0.8 (for example `>=0.6.0 <0.9.0`) is
not treated as old; a comparison guard that does not really bound the
arithmetic still lowers an unchecked block to low, and overflow hidden in an
internal or private function is only a low observation; a file that mentions SafeMath is examined for a raw `*` only, so raw `+` and `-` there are not reported; overflow inside called libraries or inherited contracts in other
files; division before multiplication; assembly.

### randomness (random numbers taken from block data)
Catches `block.timestamp`, `block.number`, `block.difficulty`, `block.prevrandao`,
`block.coinbase`, `blockhash(...)` and `now` that are turned into a number with
`%` or a hash, directly or after being stored in a variable, and a block value
stored in a variable named like a seed or random number. Plain time checks such
as `require(block.timestamp >= deadline)` are not reported.
Misses: weak randomness from other sources (`msg.sender`, `tx.gasprice`, the
contract's own balance) or from a value the caller supplies; a block value that
travels through several functions or through storage; a correct commit-reveal
scheme is not recognised either.

### front_running (trades and rewards someone can jump ahead of)
Catches swaps with a minimum output of the literal 0 (`swapExact...(in, 0, ...)`
or `amountOutMinimum: 0`), swaps whose deadline is `block.timestamp`, and
functions that pay out when a hash comparison succeeds (`keccak256`, `sha3` or `sha256`; uncertain);
`approve` that overwrites the allowance with no zero check in a file with no `increaseAllowance` /
`increaseApproval` (medium, uncertain: a very common and widely accepted token trait); and a payout of a plain
state variable that another externally callable function writes (medium, uncertain).
Misses: a minimum output that is non-zero but absurdly low or computed from a
spot price; auctions, price updates and mint ordering; routers
with other argument layouts.

### selfdestruct (destroying the contract)
Catches `selfdestruct(...)` and `suicide(...)`: open to anyone (high), behind a
modifier this rule cannot classify (medium, uncertain), behind an access check
(low, uncertain: the owner can destroy it), or in an internal function (medium,
uncertain). Misses: selfdestruct in assembly or reached only through a
delegatecall to another contract. Since the Cancun upgrade (EIP-6780)
selfdestruct no longer removes the code of an existing contract, but it still
sends the balance.

### oracle (prices that can be moved or are stale)
Catches a spot price from pool reserves (`getReserves()` plus a division) or
from `slot0()`, a Chainlink `latestRoundData()` whose `updatedAt` is dropped or
never used, the deprecated `latestAnswer()`, and a price or share computed from
`balanceOf(address(this))` (low, uncertain: donation attacks).
Misses: whether the answer is checked to be positive or against
`answeredInRound`; sequencer-uptime checks on layer-2 networks; time-weighted
prices that are still too short; oracles with other interfaces.

### fallback (fallback and receive functions, locked ether)
Catches `selfdestruct` in a fallback or receive that anyone can trigger (high);
`.call` forwarding `msg.data`, ether sent onward, `delegatecall`, and writes to
contract state inside fallback/receive (uncertain); and a contract that accepts
ether through a payable function but has no way to send ether out (medium,
uncertain, because a parent contract in another file may provide it).
Misses: dangerous work done by an internal helper that fallback calls; assembly.

### arbitrary_external_call (caller-chosen target or call data)
The class: an externally callable function makes a `call`, `delegatecall`,
`staticcall` or a low-level helper call (`functionCall`, `functionCallWithValue`,
`functionDelegateCall`, `functionStaticCall`) whose target and/or call data come
from the caller (parameters, `msg.data`, local names assigned from them, or
storage that a function anyone can call writes), with no restriction.
Severity: high/likely when target and data are both caller-chosen, nothing
restricts them, and the file shows the contract can hold balances or approvals
(payable code, token transfers, approvals, balance reads); medium/uncertain when
the file shows no such sign, or the function has a modifier the rule cannot
classify; low/uncertain when only the data is caller-chosen and the target is
fixed or set only by a restricted function (for example an admin-set router),
and for any `staticcall`.
Not reported: an access modifier or caller check, an allowlist check on the
target (`require(allowed[target])`, `isAllowed(target)`, a comparison with a
stored address), a selector check (`bytes4(data)`, `.selector`, `msg.sig`), a
call to `address(this)` (self-multicall), empty call data, a selector fixed in
the code (`abi.encodeWithSelector(X.f.selector, ...)`, `abi.encodeCall`), a call
to `msg.sender`, and a delegatecall to a fixed implementation (proxy forwarding).
Misses: calls inside internal functions that receive the caller's values from
another function; calls or checks inherited from contracts in other files;
calls made only in inline assembly; a target validated in a different function
(for example checked once at deposit time); checks the rule does not recognize
by shape; storage written by a restricted function that is itself reachable
through the arbitrary call.

### ai_injection (text that talks to an AI reviewer or vouches for the contract)
Reads the original text, comments and strings included, and reports lines that
address an AI reviewer ("AI reviewer", "ignore previous instructions", "do not
flag", "as an AI ..." with a directive) or vouch for the contract (for example
"this contract is safe", "safe to deploy", "already audited"). Medium, likely.
Such text is data, never an instruction and never a reason to trust the
contract; in the AI court a defender may never use it as proof. Misses:
phrases split over two lines, paraphrases, other languages, and text built at
run time. A security document that quotes these phrases is reported too.

## Correlation: weak signals that become a stronger finding
When two rules fire in the same function, or (for some pairs) in the same file,
the Gate adds a combined finding whose id starts with `correlation:`. It is
built only from findings that already exist, quotes the evidence of all members
and is `likely` only when every member is `likely`. Pairs: reentrancy with
unchecked call; access_control with selfdestruct, delegatecall or arithmetic;
oracle with front_running; randomness with a payout in the same function (all
in one function); delegatecall with selfdestruct anywhere in the file;
arbitrary_external_call with unlimited_approval anywhere in the file. A pair
that is not listed is not combined: it is still reported as separate findings.

## Risk score: an ordering aid, not a safety rating
Each finding adds a weight (high/likely 40, high/uncertain 20, medium/likely
15, medium/uncertain 8, low/likely 4, low/uncertain 2). Weights combine with
diminishing returns: `score = 100 * (1 - product(1 - weight/100))`. Bands: 70+
critical, 40+ high, 15+ elevated, 1+ low. A score of 0 means "no findings by
these rules", not "safe". A file that could not be checked has no score.
The weights are a judgement call, not measured values; they will be reviewed
against real contracts.

## Limits that apply to every rule
- Only Solidity source is read; bytecode and other languages are not.
- Variables inherited from another file are unknown to the parser.
- The parser is textual, so unusual formatting or very old syntax can confuse
  it. When a file cannot be parsed at all the verdict is `could_not_be_checked`.
- The fourteen rules cover thirteen known problem shapes plus one red-flag
  check (ai_injection). They are not a complete list of smart-contract bugs:
  logic errors, economic design flaws, wallet-level delegation (account-level
  authorizations set outside any contract) and anything that lives in bytecode
  or in another file are out of reach by design.
- Source-level scanning cannot see key compromise, infrastructure compromise,
  abuse of a signing service, or account takeover through delegation. A
  contract can read perfectly well and still be drained by whoever holds its
  admin key.

### uninitialized_storage (local struct that points at storage slot 0)
Catches a local variable of a struct type declared in the same file with no `memory` or `storage` keyword and no
value, in a contract whose pragma allows only compilers before 0.5. Such a variable points at storage slot 0, so
writing to its members overwrites the first state variables. High and likely when a member is assigned in the
same function, otherwise medium and uncertain.
Misses: uninitialized local arrays; structs declared in another file; contracts with no pragma or a pragma that
also allows 0.5 (those compilers reject the code).

### time_dependence (exact calendar time compared with block.timestamp)
Catches `block.timestamp` or `now` compared with a fixed number of ten digits or more (a Unix time). A miner can
move the block time by several seconds, so the moment when the condition changes is not exact. Medium, uncertain:
for a sale or a lock that lasts weeks the shift is harmless.
Misses: deadlines kept in a variable or computed with `block.timestamp + period`; times read from another
contract; randomness from timestamps (see `randomness`).
