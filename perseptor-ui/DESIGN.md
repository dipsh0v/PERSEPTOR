---
version: alpha
name: PERSEPTOR
description: A calm, dense workbench for detection engineers. Neutral surfaces, colour only for state, monospace only for data.
colors:
  light:
    bg: "#fbfbfa"
    surface: "#f4f4f2"
    surface-2: "#ecece8"
    raised: "#ffffff"
    border: "#e3e3df"
    border-strong: "#c8c8c2"
    text: "#1c1f1d"
    text-2: "#565b58"
    text-3: "#80857f"
    accent: "#2b62c4"
    ok: "#1b7546"
    warn: "#946000"
    fail: "#c2352d"
    mark: "#2f9e6c"
  dark:
    bg: "#161716"
    surface: "#1b1c1b"
    surface-2: "#232523"
    raised: "#1e1f1e"
    border: "#2c2e2c"
    border-strong: "#3f423f"
    text: "#e4e6e3"
    text-2: "#a2a7a3"
    text-3: "#767b77"
    accent: "#7ea6ef"
    ok: "#5cbf86"
    warn: "#d6a54a"
    fail: "#ef6d63"
    mark: "#9df2c4"
typography:
  fontFamily: "IBM Plex Sans, Segoe UI, system-ui, sans-serif"
  mono: "IBM Plex Mono, Cascadia Mono, Consolas, monospace"
  meta: { fontSize: 12px, lineHeight: 16px, fontWeight: 400 }
  ui: { fontSize: 13px, lineHeight: 20px, fontWeight: 400 }
  body: { fontSize: 14px, lineHeight: 22px, fontWeight: 400 }
  section: { fontSize: 16px, lineHeight: 24px, fontWeight: 600 }
  page: { fontSize: 20px, lineHeight: 28px, fontWeight: 600 }
  code: { fontFamily: "{typography.mono}", fontSize: 12.5px, lineHeight: 20px }
rounded:
  control: 6px
  chip: 4px
  dialog: 8px
spacing:
  base: 4px
  scale: [2px, 4px, 6px, 8px, 12px, 16px, 20px, 24px, 32px, 48px]
motion:
  quick: { duration: 120ms, timingFunction: "cubic-bezier(0.23, 1, 0.32, 1)" }
  panel: { duration: 180ms, timingFunction: "cubic-bezier(0.23, 1, 0.32, 1)" }
components:
  button: { height: 32px, rounded: "{rounded.control}", backgroundColor: "{colors.raised}", textColor: "{colors.text}" }
  button-primary: { backgroundColor: "{colors.text}", textColor: "{colors.bg}" }
  table-row: { height: 38px }
  sidebar: { width: 220px, backgroundColor: "{colors.surface}" }
---

# PERSEPTOR design

## Overview

PERSEPTOR is used for hours at a time by people reading reports, rules and logs. The interface stays out of the
way: neutral surfaces, one quiet accent, colour reserved for state, and the content (evidence, rules, queries)
carrying the weight. It follows the operating system's light or dark setting; the user can override it.

The app opens on Reports. Every object page puts the verdict first and the evidence one click away, never more
than two levels deep.

## Colors

- Neutrals are a warm grey ladder: `bg` for the page, `surface` for the sidebar, code and table headers,
  `surface-2` for hover and selected navigation, `raised` for panels and inputs.
- `text` for content, `text-2` for labels and metadata, `text-3` only for hints and counts that do not matter.
  `text-3` is never used for anything a user must read to decide.
- `accent` marks focus rings, the selected row, links and the active tab. Nothing else. It covers well under 5%
  of any screen.
- `ok`, `warn`, `fail` mean passed, needs a look, failed. Grey (`text-3`) means not tested. They appear as an icon
  plus words, and as a 10% wash only behind the selected state of a check.
- `mark` is the PERSEPTOR mint. It appears in the logo and nowhere else.
- No gradients, glows, coloured shadows or coloured side stripes. No pure black or white.

## Typography

- IBM Plex Sans for every label, heading and paragraph. IBM Plex Mono only for data: Sigma YAML, SIEM queries,
  indicators, hashes, paths, command lines and technique IDs.
- Five sizes: 12 (metadata, table headers), 13 (interface default, tables), 14 (reading text), 16 (section
  titles), 20 (page titles). Nothing larger inside the app.
- Hierarchy comes from weight (400, 500, 600) and from `text` against `text-2`, not from size.
- Sentence case everywhere, including table headers and buttons. No tracked uppercase labels.
- Counts, costs, durations and IDs use tabular figures.
- Reading text (report summaries, evidence, agent answers) is capped at 70 characters per line.

## Layout

- App shell: a 220 px sidebar (new analysis, search, four pages, recent reports, engine status, theme) and the
  work area. The sidebar is one step dimmer than the content.
- Page header: breadcrumb, title, one metadata line in `text-2`, actions on the right in a fixed order
  (secondary actions first, the one primary action last).
- Object pages (a report) put the key numbers in one row under the header (a `highlights` row, no cards), then
  tabs. Lists open the selected item in a panel on the right (list + panel), not on a new page.
- Spacing comes from the scale. Related things are tight (4 to 8), groups are separated by 16 to 24, sections
  by 32.

## Elevation & Depth

Depth comes from surface steps and 1 px borders. Shadows only on floating layers (menus, the command palette,
dialogs), and then a border or a shadow, never both on a static element.

## Shapes

6 px on controls and panels, 4 px on chips and code tokens, 8 px on dialogs. Inner radii never exceed outer.

## Motion & Micro-interaction

Tabs, rows, the command palette and navigation switch instantly. Panels and menus may fade in 120 to 180 ms with
an ease-out curve; nothing over 300 ms, no bounce, never `ease-in`. The one continuous animation is the spinner
on a running step, and it stops under `prefers-reduced-motion`.

## Voice & Content Strategy

Plain, specific, from the user's side: "Quiet on clean logs", "Detects its step", "Not converted: the rule matches
case-sensitively". Buttons are a verb and an object ("Download 18 rules", "Run the agent"). Errors say what went
wrong and what to do. No celebratory messages, no buzzwords, no invented numbers.

## Components

- Status: icon (passed check, warning, cross, dashed circle) plus a short phrase. One per table row.
- Checks list: one row per check with its icon, name and a one-line result, like CI checks.
- Code block: `surface` background, 1 px border, a header with what it is and a Copy button; YAML keys in
  `text-2`, nothing else coloured.
- Tables: 38 px rows, sentence-case 12 px headers on `surface`, the selected row in the accent wash.
- Long-running job: a list of named stages, each done, running (spinner) or waiting, with what it found.

## Do's and Don'ts

- Do show the report's own words next to every claim, and whether they were found.
- Do keep one worded status per row; put the rest in the panel.
- Don't nest cards, add eyebrow labels over headings, or box every block.
- Don't use monospace for labels, or colour for decoration.
- Don't animate frequent actions.
