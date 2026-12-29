# W3C WCAG 2.2 AA & MDN CSS Logical Properties Reference

## W3C WCAG 2.2 AA Key Numerical Thresholds

| Criterion | Level | Requirement | Common Failure Mode |
| :--- | :--- | :--- | :--- |
| **SC 1.4.3 Contrast (Minimum)** | AA | `>= 4.5:1` normal text; `>= 3.0:1` large text (`>=24px` or `>=18.66px` bold) | Muted gray placeholder/caption text on dark cards (`#64748b` on `#0f172a` = `3.7:1` — fails!) |
| **SC 1.4.11 Non-text Contrast** | AA | `>= 3.0:1` for interactive borders, inputs, icons, focus indicators | Subtle `1px solid rgba(255,255,255,0.08)` input borders invisible on dark mode |
| **SC 2.4.11 Focus Not Obscured** | AA (2.2) | Keyboard-focused item is never fully covered by sticky nav/banners | Sticky `64px` header hiding focused anchor/input without `scroll-margin-top: 80px` |
| **SC 2.5.8 Target Size (Minimum)** | AA (2.2) | `>= 24×24 CSS px` interactive target (or `24px` diameter clearance) | Tiny `16×16px` close (`×`) or `?` tooltip icons packed next to other buttons |

## MDN Physical → Logical CSS Property Map

| Avoid (Physical — Breaks RTL) | Use Instead (Logical — Auto-Mirrors) |
| :--- | :--- |
| `margin-left` / `margin-right` | `margin-inline-start` / `margin-inline-end` |
| `padding-left` / `padding-right` | `padding-inline-start` / `padding-inline-end` |
| `border-left` / `border-right` | `border-inline-start` / `border-inline-end` |
| `left: 0` / `right: 0` | `inset-inline-start: 0` / `inset-inline-end: 0` |
| `text-align: left` / `right` | `text-align: start` / `end` |
| `border-top-left-radius` | `border-start-start-radius` |
| `width` / `height` (writing-mode aware) | `inline-size` / `block-size` |

## Safe BiDi Code & Numeric Isolation in RTL Pages

```css
html[dir="rtl"] pre,
html[dir="rtl"] code,
html[dir="rtl"] .otp-input {
  direction: ltr;
  unicode-bidi: isolate;
  text-align: left;
}
```
