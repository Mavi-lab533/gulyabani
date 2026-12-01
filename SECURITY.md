# Security policy

Gulyabani is a security tool, so we take reports about it seriously.

## Reporting a vulnerability in Gulyabani

If you find a way to make Gulyabani run extension code, leak data, bypass the Judge, or be fooled by hostile text inside an extension, please report it privately through GitHub's **"Report a vulnerability"** option on this repository's Security tab. Please do not open a public issue for it.

We will acknowledge a report within a few days and tell you what we plan to do.

## Reporting a malicious extension

Gulyabani flags suspected extensions; it does not remove them. Confirmed findings are reported to the Open VSX maintainers, who decide on removal. If you believe an extension is malicious, report it to Open VSX directly.

## Ground rules of this project

- This repository contains no real malware. Test fixtures are harmless, hand-written samples that only imitate the shape of an attack and contact nothing but localhost.
- Gulyabani never executes extension code. Archives are read in memory only.
- A confirmed detection is named publicly only after independent confirmation. Unconfirmed findings go to the Open VSX maintainers privately. The measurement files in `measurements/` list every extension we scanned with its raw result: a flag there is a lead to read, not an accusation and not a confirmed threat.
- Gulyabani accuses code, never people.

See also: [What Gulyabani does not cover](docs/what-it-does-not-cover.md).
