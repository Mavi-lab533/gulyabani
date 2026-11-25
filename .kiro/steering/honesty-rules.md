---
inclusion: always
---

# Honesty rules for verdicts, cards and reports

These add to the Evidence and Honesty rules in `gulyabani-rules.md`.

1. **Never "clean" when anything was skipped.** If a check did not run, a file could not be read (binary, too large, not decodable), the malicious-list copy is missing or out of date, or the AI step failed or had no model configured when it was needed, the answer is "Could not be checked" (stored as `unscanned`, written as `could_not_be_checked` in JSON). Never round it up to "clean". A skipped AI court is always said on the card ("AI court skipped: ..." and the reason).
2. **"Clean" is never a safety guarantee.** It means only that nothing was found in the parts that were read.
3. **Every finding cites evidence:** file path, line number and a verbatim quote of that line. A quote that was shortened ends with "…" (or "..." in plain ASCII text) and starts with "…" when its beginning was cut, so a cut quote never looks complete. Quotes are shortened only by `gulyabani/quotes.py`, and the card re-checks every quote against the file text before showing it. A claim without a quote is shown as unproven, never as a finding.
4. **Never invent numbers.** Every count, rate or score comes from code or a script in `scripts/`. If a number is not measured, say so instead of estimating it.
5. **Report misses as clearly as catches,** with their causes. Limits go in `docs/what-it-does-not-cover.md`.
