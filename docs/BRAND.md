# Brand

## Name

**Terrako** (formerly Paranoia), from the Latin *terra*, earth, and terracotta. It is said with the stress on the second syllable, te-RRA-ko.

## Mark

The mark is a sun rising over layers of earth, drawn in pixels: a light outer arc and a red inner arc are strata, the red bars are the dawn, a light horizon line sits under them, and red and grey pixels are scattered below it.

The canonical file is `assets/brand/terrako-mark.svg`: a 44 x 44 grid, each pixel 0.88 of a cell, on a dark tile with a corner radius of 10. In the interface it is the logo tile at the top left of the header, next to the word "Terrako" set in Source Serif 4. It is flat colour, with no gradient.

| Mark colour | Hex |
| --- | --- |
| Tile | `#0F0F10` |
| Light pixels (outer arc, horizon) | `#F2EEE8` |
| Red pixels (inner arc, dawn, scatter) | `#C8202F` |
| Grey pixels (scatter) | `#77726B` |

These four belong to the mark only.

**Altumptic colours.** Black `#0d0e0f`, white `#f4f0ea` and red `#c81e2b` are the colours of Altumptic, the maker. Terrako uses them in two places only: the themes **vyshyvanka** and **vyshyvanka night**, and the embroidery. The light and dark themes and both high-contrast themes keep the earthy palette below.

- In the vyshyvanka themes the action and selection colour is red (`#a8121f` by day). The brand red is only 3.4:1 on black, so at night the action colour is the lighter `#ff6b6e`; the exact `#c81e2b` stays for graphics by day and for threads.
- Red is taken by the action, so **Danger is plum** (day, `#6b1a63`) **or lilac** (night, `#f6c6ff`), and it carries its icon or word as everywhere.

**Small sizes.** The gaps between pixels blur when the icon is small, so `scripts/brand.mjs` and `scripts/brand.py` derive two variants:

- 128 px and larger: the drawing exactly as it is.
- 33 to 127 px: solid pixels (no gaps).
- 32 px and smaller (header logo, favicon): solid pixels, no scatter, the horizon two cells thick, the tile cropped to the drawing.

## Principles

Terrako is a disassembler for ordinary people. The interface should be understandable, calm and pleasant: at first glance a person knows where they are and what they see.

- **Hierarchy before decoration.** One lighter work panel on a darker window; everything else sits directly on the window. No border around every block, no cards, no tiles with identical numbers, no gradients, sparkles, glows or emoji. Separation comes from space and from the `--line` hairline (7 % of the text colour).
- **Lots of air.** A 4 px grid (`--sp-1`..`--sp-6`); 28 px code rows; 56 px header.
- **One action colour.** Terracotta (`--accent`; red in the vyshyvanka themes) is only the main action and the selection. There is one terracotta button per screen; every other button is an outline. Names, labels and links use the light accent (`--accent-light`).
- **Plain words.** Every label is Ukrainian and plain; the technical name (PIE, SHA-256, `sub_6A90`) is secondary grey text beside it, never the label itself. English is available in Preferences (Мова / Language) and is the fallback for any missing string.
- **Honest.** Nothing in the interface claims an analysis or AI result the code did not produce. Descriptions are built by rules from real data; a missing fact is shown as "не знайдено" or a neutral sentence, never invented.

### Layout (1440x900)

| Region | Size | Content |
| --- | --- | --- |
| Header | 56 px (`--header-h`) | Logo and "Terrako" in serif, breadcrumbs, search with a `Ctrl K` hint, one settings button (every command of the old menu bar, grouped, plus preferences) |
| Left column | 256 px (`--col-left`), no border, on the window background | Segment Функції / Рядки / Імпорти; list grouped "Відомі" and "Без назви"; address in grey at the right of each name; the selected row is a terracotta tint with light text |
| Centre | the rest, one panel `--bg-panel`, radius 16 px (`--radius-panel`) | Function title in serif, a plain description, an outline "Перейменувати" button, underline tabs Про файл / Код / Схема / Як на C / Байти |
| Right column | 300 px (`--col-right`), no cards, section headings only | "Що вона робить", "Викликає", "Хто її викликає"; on the About-file screen "З чого почати" and "Відбиток файлу" |

There is no status bar of tiny numbers; information that is needed moves into the header or the panels.

## Brand constants

These are fixed and do not change with the theme. They are the roots of the interface palette below (the mark has its own four colours, above).

| Name | Hex | Use |
| --- | --- | --- |
| Ink | `#141617` | Darkest neutral; text on light, the base of Night |
| Sand | `#D4BE98` | Warm light background |
| Paper | `#E0CFB0` | Paper tone; the light theme is a calmer, lighter Paper/Ivory derived from it |
| Stone | `#777B74` | Mid neutral |
| Clay | `#C96D42` | The terracotta of the brand; the root of every accent below |
| Clay deep | `#6A2B10` | Text on Sand; the light theme's `--accent-light` |
| Night | `#141617` | Dark background of the brand |
| Night panel | `#1A1D1E` | Dark panel of the brand |
| Ember | `#E78A4E` | Accent on dark brand surfaces |
| Done / Warning / Danger | `#1D7347` / `#7A5200` / `#A12622` | Functional state colours only; never decoration |
| Kraft | `#D4A27F` | Secondary warm tone; the section map on dark (light uses a deeper `#8f6040` for 3:1) |

Never pure black on pure white. Several brand values do not reach 4.5:1 as text on the interface surfaces, so the interface tokens are adjusted minimally and every adjustment is listed below.

Typography: **Source Serif 4** 600 for headings (the file or function name, page titles, the wordmark), **Inter** 14 px for UI, **JetBrains Mono** 13.5 px with a 28 px line for code and addresses. All three are bundled (`@fontsource-variable`); nothing is loaded from the network.

Assets:

- `assets/brand/terrako-mark.svg`: the mark, which is also the app icon
- `apps/desktop/src/brand/terrako.ts` and the two `favicon.svg` files: generated by `node scripts/brand.mjs`
- the icons, lockups and social images: generated by `python scripts/brand.py`
- `assets/brand/lockup-light.png`, `lockup-dark.png`: mark and wordmark, for light and dark pages

The product's identifiers (the `paranoia` command, release file names, configuration folders, localStorage keys, IPC channels) are not part of the visual brand and have not been renamed; see [RENAME.md](RENAME.md).

## Rules

- Flat colour only, in the interface and in the mark: no gradients, glows, shadows or blur. The selected row is a flat translucent terracotta tint (`--sel`), a focused field gets a 2 px accent ring (the accent border plus a 1 px accent outline inside it), so focus changes width and not only hue.
- Text, including placeholder text, line numbers, metadata and code colours, reaches **4.5:1** on the surfaces the test measures: window, panel, field, hover, and the selected row (`--sel` over the panel and over the window). The active-segment chip carries `--text` only. In high contrast, `--text` and `--text-2` reach **7:1** (and so do `--text-addr`, in practice).
- Component boundaries and meaningful graphics reach **3:1** (WCAG 1.4.11): `--line-strong` is the field and control outline, `--edge-*` the graph edges, `--ent-*` the entropy bars, `--kraft` the section-map segment. `--line` is a decorative hairline in the standard themes (in high contrast it is a 3:1 line).
- **No opacity on text.** A quieter tone is a token that already reaches 4.5:1, never `opacity` on a token. (The test still measures `--syn-label` and `--syn-string` through the 85 % that two older rules used, as a margin.)
- **Colour is never the only cue.** Danger always also carries an icon or a word. Graph edges: green for "так" (branch taken), terracotta for "ні" (not taken), with a non-colour cue (arrowhead shape or dash) in the graph view. A protection is a check mark or "не знайдено", not a colour alone.
- **Code is restrained.** Six colours, no more: normal instructions `--syn-normal`, a call `--syn-call` with its target name `--syn-target`, jumps `--syn-jump`, operands `--syn-operand`, addresses and raw `sub_...` names `--syn-addr`. The selected or current row is a full-width tinted band.
- Users can change the theme, language, interface size and motion (Preferences), not the colours or typefaces. The theme picker offers System and six themes (light, dark, high contrast light, high contrast dark, vyshyvanka, vyshyvanka night), each card drawn in its own colours; its swatch tokens in `app.css` are kept equal to the theme's tokens by the test.
- **Embroidery goes in the frame, never under code.** Cross-stitch bands and squares (`apps/desktop/src/stitch`) appear on the welcome screen (under the header and above the footer), as thin bands under the workspace header and above the headings of About and Preferences, as a small square that sews itself while a file loads, and as a rhomb over the words of an empty state. The listing, graph, pseudocode, hex view and console never carry it, as a background or otherwise. It is flat, hidden from screen readers, still when motion is reduced (system setting or preference), and the workspace and dialog bands are left out in a window shorter than 700 px or narrower than 1000 px.
- Every colour is a token in `apps/desktop/src/styles/app.css` (`scripts/colors.test.mjs`), and every `var(--x)` must be declared there.

`apps/desktop/scripts/contrast.test.mjs` measures all of this in CI: WCAG 2.2 relative luminance on the flat tokens and on the translucent selection painted over its surface, plus an OKLab distance check for the pairs that must stay apart (graph edges, danger and accent, and the code colours): ΔE×100 of at least 10 in normal vision and at least 6 under Machado (2009) protanopia, deuteranopia and tritanopia simulation, with measured, justified floors for the pairs whose colours the design fixes (listed in the test). One ΔE×100 is roughly one just-noticeable difference on large flat patches and much less on thin glyphs, so this is a floor that keeps the pairs from being near-identical, not proof that every reader tells them apart; the non-colour cues above still apply. These are measured ratios, not a WCAG conformance claim.

## Theme tokens

Each cell is the hex value and the lowest contrast ratio measured for that token in that theme, on the surfaces named in the group. HC = high contrast (`html[data-contrast="high"]`); the two vyshyvanka themes are `html[data-palette="vyshyvanka"]` over the light or dark scheme. Dark is the home theme; the light theme is a calm Paper/Ivory derived from the Altumptic palette; the two high-contrast themes keep the same structure with text at 7:1.

New names (the system): `--bg-window`, `--bg-panel`, `--bg-field`, `--bg-seg-active`, `--text`, `--text-2`, `--text-addr`, `--accent`, `--accent-2` (hover fill), `--accent-ink`, `--accent-light`, `--sel`, `--line`, `--ok`, `--warn`, `--danger`, `--syn-normal`, `--syn-call`, `--syn-target`, `--syn-jump`, `--syn-operand`, `--syn-addr`, `--ent-low`, `--ent-mid`, `--ent-high`. Legacy aliases still in `app.css` for views that have not migrated: `--bg-0`..`--bg-4`, `--bg-hover`, `--bg-active`, `--line-2`, `--muted`, `--faint`, `--syn-bytes`, `--syn-mnem`, `--syn-ret`, `--syn-reg`, `--syn-num`, `--syn-sym`, `--syn-kw`, `--syn-punct`, `--syn-comment`, `--syn-user-comment`, `--syn-label`, `--syn-string`.

Adjustments to the specified colours (each needed to reach 4.5:1 for text, or to keep meanings apart):

- Dark `--text-addr` and `--syn-addr`: `#8E928A` to `#959991`. The specified grey reaches 4.13:1 on the selected row (terracotta at 16 % over the panel); the adjusted one reaches 4.52:1.
- Light accent: the brand Clay `#C96D42` is 3.3:1 on the Ivory panel, too low for text and for light ink on a button, so the light action colour is `#9F4824` (same hue, lower lightness; ink `#FBF7EE` on it 5.73:1). Danger is crimson `#9E1B34`, not `#A12622`, so it stays apart from the terracotta (ΔE×100 above 7); Done is `#135E37` (the specified `#1D7347` is 3.75:1 on the Paper-toned window) and Warning `#735000`.
- Dark `--accent` as a *text* colour is 4.25:1 on the active segment; it is the fill colour, and text on a selection or tint is `--text` or `--accent-light`, so `--accent` is measured as text only on window, panel and field.
- Graph edge "ні" in the light theme is `#C4653A` (3.03:1, the 3:1 graphic threshold): a darker colour would not stay apart from the green under protanopia; the arrowhead and dash cue carries the rest.

Surfaces (no ratio: these are the backgrounds):

| Token | Light | Dark | HC light | HC dark | Vyshyvanka | Vyshyvanka night |
| --- | --- | --- | --- | --- | --- | --- |
| `--bg-window` | `#e9e0cb` | `#161917` | `#f4eedd` | `#0e100f` | `#e8e1d4` | `#0d0e0f` |
| `--bg-panel` | `#f8f4e9` | `#1d201e` | `#fffdf7` | `#161917` | `#f7f4ee` | `#151617` |
| `--bg-field` | `#f1eada` | `#1f2320` | `#f1ead8` | `#1d201e` | `#efeadf` | `#1b1c1d` |
| `--bg-seg-active` | `#fbf8f0` | `#2c312d` | `#e6dcc4` | `#2e332f` | `#fbf9f5` | `#28292a` |
| `--bg-hover` | `#ece4d0` | `#252926` | `#e6dcc4` | `#2a2e2b` | `#ebe5d9` | `#202123` |
| `--sel` | `rgba(159, 72, 36, 0.14)` | `rgba(217, 120, 74, 0.16)` | `rgba(143, 58, 32, 0.20)` | `rgba(240, 154, 124, 0.22)` | `rgba(168, 18, 31, 0.12)` | `rgba(255, 107, 110, 0.15)` |
| `--line` | `rgba(30, 31, 29, 0.10)` | `rgba(236, 231, 221, 0.07)` | `#6b6c63` | `#8c9088` | `rgba(13, 14, 15, 0.11)` | `rgba(244, 240, 234, 0.09)` |

Text, measured on every surface it can sit on (columns: hex, lowest ratio). `--text` and `--text-2` on window, panel, field, active segment, hover and both selection tints; `--text-addr` on the same without the active segment; `--accent-light` on window, panel, field, active segment and both selection tints; `--accent` as a text colour on window, panel and field only:

| Token | Light | Dark | HC light | HC dark | Vyshyvanka | Vyshyvanka night |
| --- | --- | --- | --- | --- | --- | --- |
| `--text` | `#1e1f1d` 10.51 | `#ece7dd` 10.63 | `#141617` 11.50 | `#faf6ec` 10.77 | `#0d0e0f` 12.12 | `#f4f0ea` 12.84 |
| `--text-2` | `#3d403b` 6.69 | `#a9aca4` 5.69 | `#262826` 9.41 | `#e4e1d8` 8.89 | `#383631` 7.57 | `#b8b1a8` 6.87 |
| `--text-addr` | `#50544d` 4.91 | `#959991` 4.52 | `#363933` 7.43 | `#c9cbc3` 7.09 | `#524f49` 5.12 | `#a09a91` 5.25 |
| `--accent-light` | `#6a2b10` 6.79 | `#f0b28a` 7.13 | `#5a220c` 7.97 | `#f8c9a8` 7.70 | `#76101a` 7.09 | `#ffb4ae` 8.60 |
| `--accent` | `#9f4824` 4.67 | `#d9784a` 5.10 | `#8f3a20` 6.26 | `#f09a7c` 7.53 | `#a8121f` 5.83 | `#ff6b6e` 6.16 |

The action colour and its ink (ratio of `--accent-ink` on the fill; the hover fill `--accent-2` is measured the same way):

| Token | Light | Dark | HC light | HC dark | Vyshyvanka | Vyshyvanka night |
| --- | --- | --- | --- | --- | --- | --- |
| `--accent` fill | `#9f4824` ink `#fbf7ee` 5.73 | `#d9784a` ink `#161917` 5.68 | `#8f3a20` ink `#fffdf7` 7.39 | `#f09a7c` ink `#0e100f` 8.75 | `#a8121f` ink `#f7f4ee` 6.90 | `#ff6b6e` ink `#0d0e0f` 6.97 |

State colours, on window, panel, field, active segment and both selection tints:

| Token | Light | Dark | HC light | HC dark | Vyshyvanka | Vyshyvanka night |
| --- | --- | --- | --- | --- | --- | --- |
| `--ok` | `#135e37` 4.97 | `#a8cba2` 7.31 | `#1c5c38` 5.04 | `#b6ddb0` 7.72 | `#135e37` 4.91 | `#a8cba2` 8.14 |
| `--warn` | `#735000` 4.64 | `#e0a95a` 6.23 | `#6b4500` 5.37 | `#f0bd70` 6.76 | `#6e4c00` 4.89 | `#e0a95a` 6.94 |
| `--danger` | `#9e1b34` 5.01 | `#ffbfbe` 8.39 | `#8a1020` 6.11 | `#ffd5db` 8.74 | `#6b1a63` 6.75 | `#f6c6ff` 10.02 |

Code palette, on the panel, the selected row and hover:

| Token | Light | Dark | HC light | HC dark | Vyshyvanka | Vyshyvanka night |
| --- | --- | --- | --- | --- | --- | --- |
| `--syn-normal` | `#1e1f1d` 12.36 | `#ece7dd` 10.63 | `#141617` 12.93 | `#faf6ec` 10.77 | `#0d0e0f` 14.28 | `#f4f0ea` 12.90 |
| `--syn-call` | `#96431d` 5.03 | `#e8895a` 5.09 | `#8a3515` 5.75 | `#f5a47f` 5.81 | `#9c1a25` 6.00 | `#ff8a85` 6.43 |
| `--syn-target` | `#6a2b10` 7.98 | `#f0b28a` 7.13 | `#5a220c` 8.96 | `#f8c9a8` 7.70 | `#76101a` 8.35 | `#ffb4ae` 8.64 |
| `--syn-jump` | `#6e4c00` 5.82 | `#e3c88f` 8.06 | `#5e3d00` 6.98 | `#f2d590` 8.13 | `#6b4a00` 5.96 | `#e3c88f` 9.01 |
| `--syn-operand` | `#3d403b` 7.86 | `#d6d1c7` 8.61 | `#262826` 10.58 | `#e4e1d8` 8.89 | `#383631` 8.92 | `#d8d2c8` 9.74 |
| `--syn-addr` | `#50544d` 5.77 | `#959991` 4.52 | `#363933` 8.36 | `#c9cbc3` 7.09 | `#524f49` 6.03 | `#a09a91` 5.25 |

Graphics (3:1), on window, panel, field and active segment:

| Token | Light | Dark | HC light | HC dark | Vyshyvanka | Vyshyvanka night |
| --- | --- | --- | --- | --- | --- | --- |
| `--line-strong` | `#6f7067` 3.82 | `#7e827a` 3.38 | `#5a5b52` 5.04 | `#9a9d95` 4.68 | `#6d6a62` 4.15 | `#807c75` 3.51 |
| `--edge-true` | `#135e37` 5.96 | `#a8cba2` 7.40 | `#1c5c38` 5.84 | `#b6ddb0` 8.56 | `#3d6b14` 4.88 | `#a8cba2` 8.14 |
| `--edge-false` | `#c4653a` 3.03 | `#d9784a` 4.25 | `#8f3a20` 5.51 | `#f09a7c` 5.90 | `#c81e2b` 4.39 | `#ff6b6e` 5.26 |
| `--edge-uncond` | `#2f6196` 4.89 | `#81afdc` 5.74 | `#2c588c` 5.34 | `#88c0ee` 6.64 | `#2c5a8c` 5.48 | `#81afdc` 6.32 |
| `--edge-fall` | `#7a7b70` 3.27 | `#838780` 3.62 | `#5a5b52` 5.04 | `#9a978d` 4.41 | `#77736a` 3.63 | `#85817a` 3.76 |
| `--ent-low` | `#135e37` 5.96 | `#a8cba2` 7.40 | `#1c5c38` 5.84 | `#b6ddb0` 8.56 | `#135e37` 6.02 | `#a8cba2` 8.14 |
| `--ent-mid` | `#8a6a00` 3.86 | `#e3c88f` 8.16 | `#6b4500` 6.22 | `#f2d590` 9.01 | `#8a6a00` 3.90 | `#e3c88f` 8.97 |
| `--ent-high` | `#c4653a` 3.03 | `#e8895a` 5.15 | `#8f3a20` 5.51 | `#f5a47f` 6.44 | `#c81e2b` 4.39 | `#ff6b6e` 5.26 |


Legacy tokens (`--muted`, `--faint`, `--bg-*`, the older `--syn-*`) are measured as before on `--bg-0`..`--bg-3`, hover and the selected row; they are aliases of the values above (for example `--muted` is `--text-2`, `--faint` is `--text-addr`) or earthy variants of the code colours, and they disappear as the views migrate.

### What still falls short

One tint in `views.css`, pinned in `contrast.test.mjs` at the lowest measured value, so it cannot get worse unnoticed:

- The token highlight (`.hl`: the register, mnemonic or symbol you clicked) is `--warn` at 14 % with a 1 px `--warn` outline that carries the mark. The greyest code colours on it measure 4.38:1 in light, 4.17:1 in dark and 4.46:1 in light high contrast, just under 4.5:1. Dark high contrast and both vyshyvanka themes pass.

The debugger rows (`.lrow.ins.pc`, `.gb-line.pc`, the breakpoint rows) are 8 % tints and pass in every theme.

## Type scale

Defined in `app.css`. 11 px is the floor for any text (at the 85 % interface size it renders at about 9.4 px).

| Token | Size | Use |
| --- | --- | --- |
| `--fs-2xs` | 11px | Key caps, kind tags |
| `--fs-xs` | 12px | Badges, metadata |
| `--fs-sm` | 13px | Secondary UI, small buttons |
| `--fs-md` | 14px | Body UI (Inter) |
| `--fs-code` | 13.5px | Listing and code (JetBrains Mono), `--lh-code` 28px |
| `--fs-lg` | 16px | Dialog titles |
| `--fs-xl` | 22px | Section headings (Source Serif 4) |
| `--fs-title` | 28px | File and function name (Source Serif 4, 600) |
| `--fs-display` | 32px | Welcome heading |
| `--fs-hero` | 44px | Welcome wordmark (Source Serif 4) |

Weights: `--fw-regular` 400, `--fw-medium` 500, `--fw-semibold` 600, `--fw-bold` 700. Line heights: `--lh-ui` 1.5, `--lh-code` 28px. Radii: `--radius-btn` 10px, `--radius-ctl` 8px (fields, small controls), `--radius-panel` 16px. Spacing: `--sp-1`..`--sp-6` = 4, 8, 12, 16, 24, 32 px.

## Language

Interface text lives in `apps/desktop/src/i18n/` (`uk.ts` primary, `en.ts` fallback); components call `t("key", params)` (plural forms for Ukrainian: one / few / many). `scripts/i18n.test.mjs` checks key parity and that no hard-coded Latin UI text remains in the components.
