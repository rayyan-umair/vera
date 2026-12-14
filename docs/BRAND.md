# VERA brand

VERA is minimal on purpose: black, grey and one blue. Red and amber appear only when something needs attention: a critical or high finding, a fix that a re-scan rejected, a failed readiness check. If a screen is mostly colour, something is wrong with the screen.

## Mark

A record (the box) with its top-right corner open, and a verification tick that leaves through the opening. On the black masthead the box is white and the tick is blue. Files: `docs/brand/vera-mark.svg`, `docs/brand/vera-icon-256.png`, `src/Vera.App/Assets/vera.ico`.

## Type

| Role | Typeface | Used for |
| --- | --- | --- |
| Text and headings | IBM Plex Sans 400/500 | Everything; headings are Medium (500), sentence case, never bold |
| Figures | IBM Plex Sans Light (300) | KPI numbers, with tabular figures |
| Data | IBM Plex Mono | File paths, permissions, SIDs, hashes and commands only |

IDs, dates and counts are set in Plex Sans with tabular figures, not monospace. All SIL OFL 1.1.

## Colour

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| Masthead | `#111318` | `#08090B` | App bar and report header |
| Page | `#F5F6F8` | `#0B0D10` | Background |
| Panel | `#FFFFFF` | `#14171C` | Panels and tables |
| Ink | `#111318` | `#E5E7EB` | Text, primary buttons |
| Ink 2 / Muted | `#3F4652` / `#6B7280` | `#B8BEC8` / `#8A919C` | Secondary text, captions, axis labels |
| Rule | `#E3E6EA` | `#262B33` | Borders and table rules |
| Blue | `#1D4ED8` | `#6B9BFF` | Links, selection, verified, chart series |
| Blue ramp | `#E3EBFB` → `#B7CBF5` → `#6F96EA` → `#1D4ED8` → `#173A9E` | reversed lightness | Heat map counts, stacked bars |
| Warning: critical | `#C62828` | `#FF7A70` | Critical rating, rejected fix, failed check |
| Warning: high | `#B45309` | `#F5A25D` | High rating |

Medium and low ratings are ink and grey. Ratings are a small square plus the word and score ("■ High 15"), never a filled badge. Status is a line icon plus the word ("✓ Verified" in blue, "✕ Fix rejected" in red).

## Charts

Every chart is a numbered figure: sentence-case title, axis titles, a legend, values on hover, and a one-line source note. Single series are blue. Warning colours mark only the part that is a warning (the red edge on a critical heat-map cell, a red "2 critical" beside a bar). No count-up or grow animations; fades of 150 ms or less.

## Voice

Plain and exact. Say what was seen, where, and what it lets someone do. Never claim more than the evidence: "not verified: the target could not be read", not "fixed".
