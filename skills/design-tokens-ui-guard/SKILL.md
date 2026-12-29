---
name: design-tokens-ui-guard
description: Enforces strict CSS semantic design tokens, Dark/Light WCAG AA contrast (4.5:1), logical RTL/LTR properties, and complete interactive states when generating or reviewing UI components. Use when building or auditing HTML/CSS, React, or Tailwind UI components to prevent token drift and raw hex leaks. Do not use for backend APIs, database queries, or print PDF layouts.
license: MIT
compatibility: CSS Custom Properties, Tailwind CSS, React, Vue, and vanilla HTML/CSS.
metadata:
  author: practical-agent-skills
  version: "1.0.0"
---

# Design Tokens & UI Guard

## Goal
Stop AI-generated UI code from inventing random gradients, raw hex colors, broken light modes, or fixed `left`/`right` properties that fail in RTL layouts.

## Non-Negotiable Constraints
1. **Zero Raw Hex Leaks:** Use only declared semantic CSS variables (e.g., `--bg-surface`, `--text-primary`, `--border-subtle`, `--brand-accent`) outside `:root` / theme definitions. In Tailwind, ban arbitrary hex classes like `bg-[#6d28d9]`.
2. **Dual-Theme Parity:** Verify contrast meets WCAG AA (`4.5:1` body text, `3:1` large text/UI controls) in both dark mode and `[data-theme="light"]`.
3. **Logical CSS for RTL/LTR:** Use `margin-inline`, `padding-inline`, `border-inline-start`, and `text-align: start` instead of physical `left`/`right` rules.
4. **All Interactive States:** Every clickable control must define `default`, `:hover`, `:focus-visible` (visible outline), and `:disabled` states.
5. **Zero Mobile Horizontal Overflow:** Grid/flex children must use `minmax(0, 1fr)` / `min-width: 0` so `390px` viewports maintain `0px` horizontal scroll.

## Pre-Merge Verification
Scan changed CSS/HTML for raw hex codes outside `:root`, confirm keyboard `Tab` focus visibility, and check `scrollWidth === clientWidth` at `390px` and `1440px`.
