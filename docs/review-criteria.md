# How a flagged extension is reviewed by hand

The scanner and the AI court only raise questions. Nothing is called malicious until a person
has read the code and written down why. This page is the checklist, so every review is done the
same way and the decision can be checked later.

## Rules for the reviewer

1. Read the flagged lines in the real file, with the lines around them. Never judge from the
   finding text alone.
2. Never run the extension. Reading only.
3. Write the review before looking at what other people say about the extension.
4. If a rule was wrong, fix the rule first, then record the case as a false alarm. Do not
   change a decision to protect a rule.

## Checklist (answer each in one line)

- What does the flagged code do, in plain words?
- Does the behaviour match what the extension says it does (name, description, README)?
- Where does the data go: a fixed host the extension is about, or a host chosen at run time?
- Does it read things an extension for this purpose has no need for (credentials, SSH keys,
  browser data, environment variables, other folders)?
- Is the code hidden on purpose (encoded strings, built-up names, code fetched and run later)?
- Does it start by itself at install, with no user action?
- Is there a harmless, common reason (telemetry the user can switch off, updater, language
  server download, bundler output)?

## The four outcomes

| Outcome | Meaning | What it needs |
| --- | --- | --- |
| confirmed malicious | The code does harm that no honest purpose explains | At least two independent hard indicators, each quoted with file and line |
| suspicious, not confirmed | Worrying, but there is an honest explanation we cannot rule out | The open question written down |
| false alarm | The rule fired on harmless code | The harmless reason, and a rule fix if the shape is common |
| expected behaviour | The code does what the extension is for | The matching purpose |

Hard indicators (examples): sends credentials or keys to a host unrelated to the extension;
downloads and runs code from an address chosen at run time with no user action; hidden or
encoded payload that is decoded and executed; reads files unrelated to the purpose and sends
them out. A single indicator, or an indicator with a plausible honest explanation, stays at
"suspicious, not confirmed".

## Review log

One line per reviewed extension in `reviews/review-log.jsonl`:

```
{"extension": "publisher.name", "version": "1.2.3", "reviewed_utc": "2026-12-01T10:00:00Z",
 "flagged_by": ["rule ids or court"], "outcome": "false alarm",
 "indicators": [{"file": "dist/x.js", "line": 120, "what": "..."}],
 "reason": "one or two sentences", "rule_fix": null}
```

Only outcomes marked "confirmed malicious" are ever reported to the registry's security team,
and they are reported there first, before anything is published.
