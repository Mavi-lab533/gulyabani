# Bugfix Requirements Document

## Introduction

A real scan of `redhat.vscode-yaml` 2.1.2026112008 (a development sample, not part of the measurement manifest) produced three false alarms in Stage 1. Each one flags harmless content as a finding, which makes a normal extension look suspicious:

1. `raw_ip` fires on the unspecified address `0.0.0.0` (for example `s.ip="0.0.0.0"` in telemetry code). The same signal then also feeds `wallet_secret_with_outbound` as the outbound address.
2. `invisible_unicode` fires on the no-break space U+00A0, which is ordinary visible whitespace in normal source files.
3. `name_collision` fires for an extension that is itself on the saved popular-extensions list, because the check compares it with the other popular extensions of different namespaces.

Only these three behaviours are fixed. No other detection rule changes. The ruleset version constant (`RULESET_VERSION` in `gulyabani/constants.py`) must be raised, because verdicts for the same archive change and cached verdicts must not be reused.

Relevant code: `ip_hits` and `invisible_hits` in `gulyabani/filter/static_rules.py`, `wallet_secret_signals` in `gulyabani/filter/chain_refs.py` (which reads `raw_ip` signals), and `name_collision` in `gulyabani/filter/identity.py` with the popular list in `gulyabani/filter/popular.py`.

## Bug Analysis

### Current Behavior (Defect)

1.1 WHEN a line of an executable file contains the IPv4 literal `0.0.0.0` (for example `s.ip="0.0.0.0"`) THEN the system raises a medium `raw_ip` signal for that line.

1.2 WHEN a file names wallet secrets and also contains the literal `0.0.0.0` THEN the system raises `wallet_secret_with_outbound` because the `0.0.0.0` `raw_ip` signal is counted as the outbound address.

1.3 WHEN a line contains the no-break space U+00A0 and no other invisible character THEN the system raises a medium `invisible_unicode` signal, because `str.isprintable()` is false for U+00A0.

1.4 WHEN the scanned extension is itself on the saved popular-extensions list THEN the system compares it with the other popular extensions of different namespaces and can raise a medium `name_collision` signal against one of them.

### Expected Behavior (Correct)

2.1 WHEN a line of an executable file contains the IPv4 literal `0.0.0.0` THEN the system SHALL NOT raise `raw_ip` for that literal.

2.2 WHEN the only address-like text in a file is `0.0.0.0` THEN the system SHALL NOT raise `wallet_secret_with_outbound`, because `0.0.0.0` is not counted as an outbound address.

2.3 WHEN a line contains the no-break space U+00A0 and no other invisible character THEN the system SHALL NOT raise `invisible_unicode`.

2.4 WHEN a line contains U+00A0 together with any other flagged invisible character THEN the system SHALL still raise `invisible_unicode` for that line, and the hit list and the codepoints on the signal SHALL name only the other character, not U+00A0.

2.5 WHEN the scanned extension is on the saved popular-extensions list THEN the system SHALL NOT raise `name_collision` for it. The exact condition is: the casefolded `namespace.name` of the scanned extension equals the casefolded `id` of an entry in the saved popular list. The exemption is decided by this identifier only, never by display name, description or similarity score.

2.6 WHEN the ruleset changes as described above THEN the system SHALL raise `RULESET_VERSION` from "6" to "7" so that cached verdicts made with the old rules are not reused, and the docs and summary SHALL say so.

2.7 WHEN the behaviour changes THEN the docs that describe it SHALL be updated to the new behaviour, including the row in `docs/documented-incidents.md` that says harmless no-break spaces are flagged, the "Invisible character is broad" and "Local addresses" lines in `docs/what-it-does-not-cover.md`, and the module docstring notes in `gulyabani/filter/static_rules.py`.

### Unchanged Behavior (Regression Prevention)

3.1 WHEN a line contains any other IPv4 address (a real routable address, loopback `127.0.0.1`, private ranges such as `192.168.x.x`, `255.255.255.255`) THEN the system SHALL CONTINUE TO raise `raw_ip`, and a test SHALL prove that a real routable address still raises it.

3.2 WHEN a line contains any IPv6 literal that is currently reported THEN the system SHALL CONTINUE TO raise `raw_ip` exactly as before. The IPv6 unspecified address `::` is already skipped and is not changed.

3.3 WHEN a file names wallet secrets and has a `raw_ip` or `tunnel_service` signal from any address other than `0.0.0.0` THEN the system SHALL CONTINUE TO raise `wallet_secret_with_outbound`.

3.4 WHEN a line contains a zero-width character, a bidirectional control, a variation selector, a tag character, or any other character that `str.isprintable()` rejects except U+00A0 THEN the system SHALL CONTINUE TO raise `invisible_unicode`, with one test per category.

3.5 WHEN a byte-order mark U+FEFF is at the very start of a file THEN the system SHALL CONTINUE TO ignore it, and a U+FEFF anywhere else SHALL CONTINUE TO be flagged.

3.6 WHEN an extension is not on the saved popular list (an Evil Twin, including one that copies a popular display name, description or namespace-like name) and scores at or above the similarity threshold against a popular extension of another namespace THEN the system SHALL CONTINUE TO raise `name_collision`, and a test SHALL prove it.

3.7 WHEN the popular list is empty or cannot be loaded THEN the system SHALL CONTINUE TO skip the check with the existing note, and an extension from the same namespace as a popular entry SHALL CONTINUE TO not be compared with that entry.

3.8 WHEN any existing malicious-detection test runs THEN the system SHALL CONTINUE TO pass it with no assertion loosened. If a test changes on purpose, only its assertion is changed to the exact new value, and the summary says which test and why.

## Bug Condition

```pascal
FUNCTION isBugCondition(X)
  INPUT: X of type ScanInput (line text, file text, or scanned extension identity)
  OUTPUT: boolean

  RETURN ( ip_literals(X.line) CONTAINS "0.0.0.0" )                          // defect 1
      OR ( invisible_chars(X.line) = { U+00A0 } )                            // defect 3 (only U+00A0 is invisible)
      OR ( casefold(X.namespace + "." + X.name) IN casefold(popular_ids) )   // defect 4
END FUNCTION
```

```pascal
// Property: Fix Checking
FOR ALL X WHERE isBugCondition(X) DO
  result ← scan'(X)
  ASSERT no raw_ip for the 0.0.0.0 literal
     AND no wallet_secret_with_outbound caused only by 0.0.0.0
     AND no invisible_unicode when U+00A0 is the only invisible character
     AND no name_collision when the extension id is on the popular list
END FOR

// Property: Preservation Checking
FOR ALL X WHERE NOT isBugCondition(X) DO
  ASSERT scan(X) = scan'(X)
END FOR
```

Mixed case: a line with `0.0.0.0` and a real address still raises `raw_ip` for the real address, and a line with U+00A0 plus another invisible character still raises `invisible_unicode` for the other character.
