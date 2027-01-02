---
name: bottomless
description: Bathymetric Monograph design system for bottomless.spiritledsoftware.com and its Starlight documentation.
colors:
  paper-light: "#f5f9fc"
  surface-light: "#ffffff"
  surface-alt-light: "#edf2f6"
  ink-light: "#0c131a"
  muted-light: "#475563"
  rule-light: "#d4dde6"
  marine-ink-light: "#0d47a1"
  marine-hover-light: "#083378"
  marine-soft-light: "#e6f0fc"
  marine-field-light: "#0a2540"
  warning-light: "#b84310"
  warning-soft-light: "#fdf0e8"
  paper-dark: "#071017"
  surface-dark: "#0d1722"
  surface-alt-dark: "#111e2c"
  ink-dark: "#f0f5fa"
  muted-dark: "#96a8ba"
  rule-dark: "#1e3042"
  marine-ink-dark: "#58b4ff"
  marine-hover-dark: "#85caff"
  marine-soft-dark: "#0e2740"
  marine-field-dark: "#0b1c2e"
  warning-dark: "#fb923c"
  warning-soft-dark: "#2b180c"
typography:
  display:
    fontFamily: "Space Grotesk, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "clamp(2.85rem, 6.8vw, 5.4rem)"
    fontWeight: 700
    lineHeight: 0.96
    letterSpacing: "-0.04em"
  heading:
    fontFamily: "Space Grotesk, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "clamp(1.75rem, 3vw, 2.55rem)"
    fontWeight: 700
    lineHeight: 1.08
    letterSpacing: "-0.03em"
  body:
    fontFamily: "Space Grotesk, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
  sm:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
rounded:
  none: "0px"
  sm: "4px"
  md: "6px"
  pill: "999px"
---

# Design System: bottomless

**North Star: "The Bathymetric Monograph"**

`bottomless.spiritledsoftware.com` pairs Swiss architectural cartography with the physical metaphor of a thin, fast local NVMe surface plane opening into an endless encrypted object-storage vault. Both light and dark editions sync across `/` and `/docs` via Starlight's `starlight-theme` storage key.

## Core Rules

- **Strict 2-font / 3-body-size discipline:** `Space Grotesk` (display + UI) and `JetBrains Mono` (commands, paths, flags, traces). Below the hero, lock text to `--text-heading`, `--text-body` (`1rem`), and `--text-sm` (`0.875rem`), differentiating subheadings and controls by weight and ink rather than intermediate font sizes. Never place `< 13px` text above the fold.
- **Flat-surface discipline:** No `box-shadow` elevation, no `backdrop-filter: blur()`, no `filter: invert()` theme swaps, no purple/neon gradients. Depth comes strictly from architectural field contrast, `1px` hairlines, and dedicated light/dark Nano Banana monograph plates (`#f5f9fc` light, `#071017` dark).
- **Zero UI chrome clutter:** Sections start directly with `<h1>` or `<h2>` (no pre-heading uppercase eyebrows, no decorative chips/badges, no fake telemetry dots, no nested cards, no em-dashes in copy).
- **Zero horizontal overflow at 390px:** Every grid column sets `min-width: 0`, command surfaces wrap cleanly on narrow screens, and tables adapt or stay cleanly bounded inside scroll containers without overflowing the viewport.
- **Canonical `GLOSSARY.md` vocabulary:** Always use **Volume**, **Chunk**, **Pack**, **Inline Payload**, **Local Cache**, **Dirty Chunk**, **Pin**, **Hydrate**, **Evict**, and **Lease**.
