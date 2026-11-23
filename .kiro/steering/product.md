---
inclusion: always
---

# Product: Gulyabani

Gulyabani is a ghoul from Turkish folklore that misleads night travellers. In this project it guards AI code editors: it detects malicious, impersonating ("evil twin") and compromised ("possessed") extensions on Open VSX, and explains every verdict with line-level evidence in plain language.

## The two gates
- **Extension Gate** (the main product): `gulyabani scan <namespace>.<name>` reads an Open VSX extension archive in memory, runs the Stage 1 checks and, when needed, the AI court (Hunter, Gulyabani, Judge), and prints an X-Ray Card. Spec: `.kiro/specs/core-detection-pipeline/`.
- **Contract Gate** (experimental): `gulyabani scan-contract <file.sol>` reads one Solidity file as text and reports source patterns. It is a pattern scanner, not protocol security, and it never says "clean". Limits: `docs/contract-gate-limits.md`.

## Users
Hobbyist and professional developers using Kiro or other Open VSX–based editors; small teams without a security department. Assume the reader is NOT a security expert.

## Voice and tone
- UI text is short, plain English. Explain what an extension does in everyday words before any technical detail.
- Halloween theme is welcome in naming and visuals (Haunted House, Graveyard, Autopsy), but never at the cost of clarity. A user must always understand: is it safe, why, what should I do.

## Component names (use consistently)
- Hunter — AI agent that argues "malicious" with cited evidence.
- Gulyabani — AI devil's advocate that tries to refute the Hunter.
- Judge — deterministic code that makes the final decision.
- X-Ray Card — plain-language safety label per extension.
- Haunted House — dashboard.
- Graveyard — archive of confirmed malicious extensions with Autopsy reports.
- Possession — a trusted extension whose behavior suddenly changes in a new version.
- Evil Twin — an impersonating copy of a real extension.

## Success means
A judge or user can open the dashboard, pick any extension, and within 10 seconds understand the verdict and the exact lines that prove it.
