# Crew watch review

A Kiro Crew scheduled job that read the results of the local watch scan (every 6 hours, then every hour on 2026-12-01) and reported what needs a person's attention. We stopped it on the evening of 2026-12-01; its scheduled tasks are disabled and everything below describes what it did until then. Crew reads and reports; it does not scan.

## What feeds it

`scripts/run_watch_local.ps1` scans 19 popular Open VSX extensions with `gulyabani scan --no-ai --output json` and writes one card per extension to `samples/watch/cards/` and one line per scan to `samples/watch/watch-log.jsonl`. A Windows scheduled task (`scripts/register_watch_task.ps1`, task name `GulyabaniWatch`) ran it every 6 hours while the computer was on mains power (every hour on 2026-12-01).

## The Crew job

`scripts/register_crew_watch_review.ps1` adds the job and a logon task that starts the Crew gateway. The job prompt is in that script. In short, for each extension Crew reads the newest and the previous card, takes the verdict from the card field `verdict.verdict`, and appends one JSON line to `samples/watch/crew-review.jsonl` with the UTC time, the number of cards read, the extensions flagged (suspicious or malicious), the extensions that could not be checked, the number of clean ones and the extensions whose verdict or findings changed.

The job runs with `--approval-mode auto` because nobody is there to approve a tool call. Its prompt limits it to reading, and the only file it writes is its own summary line.

## Limits

- The gateway must be running for the job to fire. Crew has no Windows background service, so a logon task starts it.
- A flagged popular extension is a lead for a person to read with [the review checklist](review-criteria.md), not a finding. Possession alerts ("new in this version") on well-known extensions are expected to include harmless updates.
- The first run counted "could not be checked" as flagged. The prompt was fixed and the second run matched the cards. Check a new prompt against the cards before trusting it.

## Record so far

- The watch scan has run 5 times (95 cards, all exit code 0): 2026-11-30 about 07:45 and 08:00, 14:00 and 20:00 UTC, and 2026-12-01 about 02:00 UTC. The two runs near 08:00 are a manual re-run. The record covers about 18 hours, not several days.
- Crew has written 5 review lines. The first run counted wrongly (see above); the later four report the same groups: 5 flagged, 4 could not be checked, 10 clean.
- The fifth run (2026-12-01 03:29 UTC) listed `vscodevim.vim` as changed. We checked the two cards by hand: the version went from 1.33.0 to 1.33.1 and the verdict stayed suspicious (the "new in this version" note was gone from the newer card). So Crew caught a real update. That is one case, not a measured detection rate.
