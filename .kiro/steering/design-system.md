---
inclusion: fileMatch
fileMatchPattern: "{dashboard,web,static,templates,docs}/**"
---

# Gulyabani Design System

Minimal, calm, serious. A security tool that feels like a well-made instrument, not a Halloween party.
The Halloween theme is a whisper, never a costume: one small mascot, a few words, nothing more.

## Principles

1. **Less, but exact.** Every element must earn its place. If removing it changes nothing, remove it.
2. **Verdict first.** The first thing the eye finds on any screen is the verdict and a one-line plain-language reason.
3. **One accent.** One brand accent color. Verdict colors are the only other colors on screen.
4. **Color never works alone.** Every verdict color is paired with a text label and an icon shape.
5. **Evidence is monospace.** Code and line references are always monospace. Everything else is sans-serif.
6. **Honest labels.** Every number carries a badge: Proven, Measured or Estimated. Demo data carries a visible RECORDED badge; live data carries LIVE.

## Color (dark theme is the default; light theme mirrors it)

| Token | Value | Use |
|---|---|---|
| `--bg` | `#0B0D10` | page background |
| `--surface` | `#12151A` | cards, panels |
| `--border` | `#1E232B` | 1px dividers and card edges |
| `--text` | `#E6E8EB` | primary text |
| `--muted` | `#8B93A0` | secondary text, captions |
| `--accent` | `#8B7CF6` | brand accent: links, focus ring, logo glyph (soft violet) |
| `--clean` | `#3FB68B` | verdict: clean |
| `--suspicious` | `#E3A93B` | verdict: suspicious |
| `--malicious` | `#E5534B` | verdict: malicious |
| `--unscanned` | `#7A8594` | verdict: unscanned / unknown |

Contrast: body text must reach WCAG AA (4.5:1). Verdict colors are used on `--surface` only with a label.

## Typography

- Sans: `Inter`, fallback `system-ui, sans-serif`.
- Mono: `JetBrains Mono`, fallback `ui-monospace, monospace`.
- Scale (px): 12 caption, 14 body, 16 lead, 20 section title, 28 page title, 40 verdict word.
- Weights: 400 body, 500 labels, 600 titles. No other weights. No italics except in quoted evidence.
- Line height: 1.5 body, 1.2 titles.

## Spacing and shape

- 4px base grid. Allowed steps: 4, 8, 12, 16, 24, 32, 48, 64.
- Cards: 1px `--border`, radius 8px, padding 24px, no shadow.
- Max content width 880px, centered. One column by default.
- Generous whitespace between sections (48px). Never fill space just because it is empty.

## Components

- **X-Ray Card:** verdict word (40px, verdict color) + icon shape, one-sentence plain-language reason, then three quiet sections: What it does, Why this verdict, What to do. Technical evidence is collapsed by default behind "Show evidence".
- **Evidence block:** monospace, 14px, line numbers in `--muted`, the cited line highlighted with a 2px left border in the verdict color.
- **Badge (Proven / Measured / Estimated):** 12px caps, 1px border, no fill. Proven = `--clean`, Measured = `--accent`, Estimated = `--muted`.
- **Live / Recorded badge:** small dot + word. LIVE = `--clean` dot, RECORDED = `--muted` dot.
- **Court transcript (Hunter vs Gulyabani):** two quiet columns, role name as label, quoted lines in monospace, the Judge's ruling below in a single line.
- **Buttons:** one primary (filled `--accent`), everything else text-only. Max one primary button per screen.

## Verdict shapes (non-color cue)

- clean: circle with check
- suspicious: triangle with exclamation mark
- malicious: octagon with cross
- unscanned: dashed circle with question mark

## Halloween touches (allowed, and only these)

- The Gulyabani mascot, small, next to the product name (see Mascot below).
- Section names: "Haunted House" for the dashboard, "Exorcism check" for the clean-after-update check.
- Plain-language verdict copy may use one light phrase per card at most (e.g. "something is lurking in this update"). Technical text stays dry and precise.
- No fog, no blood, no cobwebs, no gradients in the interface, no animated spooky effects. (The mascot's own artwork is the only exception: see Mascot.)

## Mascot

Gulyabani is a bearded night guard: big head, huge eyes, long white beard and moustache, small body. Flat colors, no outlines, no fine detail, so it stays readable at 32px. It is used only in the places below.

| Pose | File | Meaning | Where |
|---|---|---|---|
| Scanning | `gulyabani-scanning` | eyes open, looking sideways | scan in progress, loading |
| Clean | `gulyabani-clean` | eyes closed, "z z" | clean verdict card, empty states |
| Suspicious | `gulyabani-suspicious` | one eye narrowed, magnifier | suspicious verdict card |
| Malicious | `gulyabani-malicious` | eyes glowing, arms raised | malicious verdict card |

Mascot palette (artwork only, never UI chrome):

| Token | Value | Use |
|---|---|---|
| `--mascot-skin` | `#E6DCEF` | face |
| `--mascot-beard` | `#FFFFFF` | beard |
| `--mascot-hair` | `#A9A2C2` | moustache, brows, hair |
| `--mascot-robe` | `#241548` | body |
| `--mascot-neon` | `#B44DFF` | eyes, sash, glow |

Rules:
- The mascot never replaces the verdict word, color and shape. It sits beside them, 64 to 96px on a card, at most once per screen.
- The UI accent stays `--accent` `#8B7CF6`. The neon `#B44DFF` is for the mascot and brand artwork (README header, social image, video), not buttons or links.
- Large hero use (README, Devpost cover, video intro) is allowed. Result screens stay calm and factual.
- Files: icon `brand/gulyabani-icon.svg` (avatar, favicon), poses `brand/gulyabani-<pose>.svg`, social image `brand/social-preview.png` (1280x640).

## Motion

- Only functional: 150ms fade/expand for collapsibles and focus. Respect `prefers-reduced-motion`.

## Accessibility

- Keyboard reachable everywhere, visible focus ring (2px `--accent`).
- Every icon has a text equivalent. Verdict is announced as text, not just color.
- Layout works down to 360px width.

## Never

- No stock photos, no illustrations of hackers, no matrix rain, no skulls.
- No more than two font families, no more than one accent color.
- No unexplained jargon on the X-Ray Card; define every technical term in plain words first.
