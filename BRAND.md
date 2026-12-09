# Brand

Trivzor / Тривзор. Wordmark lowercase trivzor. Personal Security & Privacy Monitor. See. Know. Control. / Видеть. Знать. Контролировать.

## Approved visual identity

The owner-approved visual references supplied on 2026-12-08 are authoritative. Quiet Security, Modern Native Minimalism. Do not redesign the mark, substitute shields or locks, or change the visual identity without explicit owner approval.

Three identical broad angular chevrons, rotated 120 degrees around one central point. Each chevron has a shallow peaked outer edge, parallel straight ends and an inner peaked edge; the mark is not three thin arrowheads. The center is a contrasting outlined circle with a small filled dot. It represents the computer and user, surrounded by Access, Privacy and Security. No literal mythological imagery, shields, locks, hacker motifs or ornament.

The dark presentation uses Mint chevrons with a light ring and dot. The light presentation uses Teal chevrons with a dark ring and dot. The monochrome presentation uses the same geometry in a single foreground color. The lowercase wordmark is a geometric sans-serif concept; final custom wordmark outlines are not yet available. Current SVG uses the system sans-serif fallback, not a new approved typeface.

## Colors

| Name | Hex |
|---|---|
| Night | #111C26 |
| Slate | #1C2B36 |
| Trivzor Teal | #137F76 |
| Mint | #4DC9BB |
| Frost | #F3F6F8 |

Dark surface text #E7EFF3, secondary #9BAEBE, light surface text #172832. Semantic colors in [tokens.json](assets/brand/tokens.json). Flat colors; no gradients.

## Canonical vector assets

- [Light-surface symbol](assets/brand/symbol.svg), [dark-surface symbol](assets/brand/symbol-dark.svg), [monochrome symbol](assets/brand/symbol-mono.svg).
- [Primary app icon](assets/brand/app-icon.svg): rounded Night square, Mint mark and light central ring/dot.
- [Accent icon](assets/brand/app-icon-accent.svg): rounded Teal square, white chevrons and light central ring/dot.
- [Light icon](assets/brand/app-icon-light.svg): rounded Frost square, Teal chevrons and dark central ring/dot.
- README banners: [English](assets/brand/readme-banner-en.svg) and [Russian](assets/brand/readme-banner-ru.svg). Identical centered vertical mark, lowercase wordmark, separator, typography and Night/Mint palette; descriptor and single slogan localized to the corresponding README language. Follows the approved positioning reference.

These editable vectors reconstruct the supplied visual reference, not the original vector source. All variants share the same 128-unit chevron and center geometry. Keep them synchronized; native pixel-size and visual acceptance remain required before shipping.

## Tray icon contract

Dark rounded-square background. Preserve three-part identity even when simplified at 16 px. Five approved states: active (Mint), attention (amber #E39138), critical (red #DC4C64), degraded coverage (yellow #D6B04C), paused (gray #8493A2). The states must additionally differ by small graphical indicators and meaningful localized tooltip text, never color alone. No continuous blinking, spinning or animation. Do not show normal coverage when the sensor is unavailable.

[Native Windows ICO](assets/brand/app-icon.ico) contains 16, 32, 48 and 256 px lossless RGBA frames rasterized directly from the canonical Night/Mint SVG. Regenerate with `python scripts/generate-icon.py` using optional CairoSVG, Pillow and zopfli asset tools; no runtime/build dependencies added. `crates/trivzor/build.rs` embeds the checked-in ICO as a Windows icon group for native binaries, and the window class loads shared large/small icons. Actual Windows visual acceptance remains pending.

Remaining production assets: final custom wordmark outlines, horizontal lockups, additional standalone 16–256 px PNG, simplified small/tray variants and indicators, installer/navigation icons, social preview 1280×640 and favicon. Test contrast, scaling, high DPI and actual tray size. The approved visual direction is settled; these tasks are faithful implementation and acceptance, not an invitation to redesign.

Windows executable identity: Trivzor product name, role-specific GUI/CLI descriptions, automatically derived numbered file/product version, public pseudonym Stanley Lloyd and copyright notice, matching original filenames and English Unicode translation. Embedded metadata is required for every future Windows package; no real identity or organization metadata.
