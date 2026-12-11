# Moodboard: "Posto de Controle"

The site should feel like a checkpoint booth, not a SaaS landing page.
The firewall's job is to stop things at a gate and stamp them, so the
visual language comes from the printed paperwork of physical checkpoints.

## References (described, not copied)

- **Customs and border paperwork.** Carbon-copy forms with numbered
  fields, a rubber stamp hit slightly crooked, a little ink missing at the
  edges. This becomes the "inspection ticket": each tool call is a form,
  and the verdict is a stamp.
- **Road works and loading docks.** Yellow/black hazard tape at 45°, and
  stencilled lettering sprayed onto plywood or concrete. This becomes the
  hazard band at the top of the page and the stencil headings.
- **Industrial sector plates.** Enamel or riveted metal signs: "SETOR 03",
  "ÁREA RESTRITA", wide caps and generous letter spacing. This becomes the
  plate labels used for section names and metadata.
- **Railway and Swiss timetable print.** Strict grids, 2px rules and
  numbers set large. This becomes the results strip and the red team
  tables.
- **Terminal output.** Mono type for anything the machine says: tool
  names, arguments, policy ids. These are never paraphrased in prose.

## Mood words

Official. Blunt. Printed. Auditable. Slightly worn, never grungy.

## Rules

| Do | Don't |
|---|---|
| Square corners, 2px solid rules | Rounded cards, hairline borders |
| Flat colour; offset block shadow (6px, no blur) | Blur shadows, glassmorphism, gradients |
| Yellow only for caution: hazard band, highlight, plate | Yellow as a body text colour (1.36:1 on paper) |
| Red / amber / green only for verdicts (deny / hold / allow) | Using verdict colours as decoration |
| Stamps rotated −7° to +5°, double border | Neon glows, animated "scanning" effects |
| Real numbers from `redteam/results/latest.json`, with their caveats next to them | Rounded-up or unmeasured claims |
| Real policy ids and tool names | Lorem ipsum |

## Type

- **Big Shoulders Stencil** (900/700) for display headings and stamps.
- **Archivo** at `font-stretch: 125%` (expanded), 600–800, uppercase and
  tracked, for plates, nav, buttons and ticket headers.
- **IBM Plex Sans** for body text.
- **IBM Plex Mono** for code, tool calls and footnotes.

All four are open-licence (SIL OFL). The preview loads them from Google
Fonts. The Astro site will self-host them, so it makes no third-party font
request.

## Colour

The spec palette is kept as is. Small text uses darker (light mode) or
lighter (dark mode) variants so it reaches 4.5:1. The ratios are measured
and noted in `tokens.css`. Dark mode uses `#0E0E0C`, with paper-coloured
text and yellow print shadows; the verdict colours are lifted only enough
to stay readable.

## Components planned for phase 6

- Hazard band
- Sector plate
- Inspection ticket and stamp
- Results strip
- Verdict badge
- Policy card: a Cedar source with its `@id`
- Cedar playground, styled as a ticket you fill in and stamp
- Starlight overrides for the header, sidebar, code blocks and asides

## Motion

Almost none. Buttons nudge 2px on hover. A stamp may "land" once
(scale 1.08 → 1, 120 ms) when the playground returns a verdict. All motion
is off under `prefers-reduced-motion`.
