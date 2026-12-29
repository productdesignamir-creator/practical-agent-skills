---
name: design-tokens-ui-guard
description: Enforces semantic CSS design tokens, W3C WCAG 2.2 AA accessibility thresholds (SC 1.4.3, 1.4.11, 2.4.11, 2.5.8), Dark/Light theme parity, and MDN CSS Logical Properties for RTL/LTR bidirectional UIs. Use when reviewing or editing CSS, Tailwind, React/Vue/HTML components, or design systems. Do not use for backend APIs, database schemas, or non-visual scripts.
license: MIT
metadata:
  author: practical-agent-skills
  version: "2.0.0"
  references: "W3C WCAG 2.2 AA (1.4.3, 1.4.11, 2.4.11, 2.5.8), MDN CSS Logical Properties"
---

# Design Tokens, WCAG 2.2 AA & RTL/LTR UI Guard

Prevent visual regressions, hardcoded hex leaks, broken Dark/Light contrast, and RTL layout bugs before UI changes ship.

## Automated Pre-Scan (Run Before Visual Review)

```bash
# 1. Raw hex color leaks outside token definition files
grep -rnE "#[0-9a-fA-F]{3,8}\b" src/ --exclude="*tokens*" --exclude="*variables*"

# 2. Physical directional CSS properties that break RTL layouts
grep -rnE "\b(margin|padding|border)-(left|right)\b|text-align:\s*(left|right)" src/
```

## 4-Pillar Engineering Checklist

### 1. Zero Raw Color Leaks (Semantic Tokens Only)
- Never write raw hex (`#fff`, `#0f172a`) or `rgb()` inside component styles when a semantic token (`var(--bg-surface)`, `var(--text-primary)`, `var(--border-subtle)`) exists.
- Every new surface or badge MUST define values for **both Light and Dark** themes (and respect `prefers-color-scheme` on first paint before JS hydration to avoid theme flash).

### 2. W3C WCAG 2.2 AA Quantitative Thresholds
Audit every changed component against these four mandatory AA criteria (full reference in [references/wcag22-logical-css.md](references/wcag22-logical-css.md)):
- **SC 1.4.3 Contrast (Minimum):** `>= 4.5:1` for normal text; `>= 3.0:1` for large text (`>= 24px` regular or `>= 18.66px` bold). Check BOTH Dark and Light modes.
- **SC 1.4.11 Non-text Contrast:** `>= 3.0:1` for UI control boundaries (inputs, checkboxes, toggle switches, focus rings, active icons) against adjacent surface colors.
- **SC 2.4.11 Focus Not Obscured (WCAG 2.2):** Focused elements MUST NOT be completely hidden behind sticky headers, floating cookie banners, or bottom bars — set `scroll-margin-top` / `scroll-margin-bottom` on scrollable targets.
- **SC 2.5.8 Target Size (Minimum, WCAG 2.2):** Interactive pointer targets MUST be at least **`24×24 CSS px`** (or meet the 24px spacing circle exception); aim for **`44×44 px`** on primary mobile touch controls.

### 3. Bidirectional (RTL / LTR) Layout & Code-Block Safety
- Replace physical properties (`margin-left`, `padding-right`, `border-left`, `text-align: left`) with **MDN CSS Logical Properties** (`margin-inline-start`, `padding-inline-end`, `border-inline-start`, `text-align: start`).
- **BiDi Code-Block Isolation:** Inside `dir="rtl"` pages (Arabic, Persian, Hebrew), code snippets (`pre`, `code`), URLs, CLI commands, and 6-digit OTP inputs MUST explicitly set:
  ```css
  direction: ltr;
  unicode-bidi: isolate;
  text-align: left;
  ```
  so punctuation and paths never mirror or scramble.

### 4. Responsive & Overflow Gate
- Verify `document.documentElement.scrollWidth <= window.innerWidth` at **390px (mobile)**, **768px (tablet)**, and **1440px (desktop)**.
- Never clip long translated strings (German, Russian, Persian) inside fixed-height pills or buttons — use `min-height` + flexible wrapping.

## Required Output Format

Return findings as:
- **Violations Table:** `File:Line | Pillar (Token / WCAG 2.2 / RTL / Overflow) | Severity | Exact Fix`
- **Ready-to-Apply Patch:** Minimal CSS/JSX diff using semantic tokens and logical properties.
