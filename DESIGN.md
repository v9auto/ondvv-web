# DESIGN.md — ondvv.com

Design system for ondvv.com, extracted from the live homepage (`index.html`,
uwu-style, deployed 2026-11-08). The homepage is the source of truth and is
**never edited**; every other page (`about / works / log / links`, sharing
`styles.css`) is built from the tokens below so the whole site reads as one.

Method (per the Refero DESIGN.md approach): tokens first, one accent, real
product restraint — no neon wash, no decorative gradients, no AI-slop chrome.

## Colour tokens

| Token | Value | Role |
|---|---|---|
| `--bg` | `#030403` | Page ground — near-black with a green tint |
| `--bg-raise` | `#0a0e04` | Raised ground |
| `--card` | `rgba(10,14,4,.72)` | Card fill over `--bg` (effective `#080b04`) |
| `--paper` | `#f4ffd6` | Primary text — warm paper white |
| `--paper-dim` | `#cfd9b2` | Secondary body text |
| `--muted` | `#8a927a` | Meta labels, dates' neighbours, footer small print |
| `--acid` | `#ceff1c` | **THE accent** — links, headings, active nav, the one signal colour |
| `--acid-dim` | `#9dc400` | Dim acid — log dates, quiet accents |
| `--line` | `rgba(206,255,28,.22)` | Hairline borders on dark (replaces shadows) |
| `--line-soft` | `rgba(255,255,255,.14)` | Secondary hairlines, dashed separators |

Rules: `--acid` is the only saturated colour on any page. Body text is always
`--paper` / `--paper-dim`; `--muted` is for small meta text only. No gradients
except the homepage's own (which stays untouched); separation is by hairline,
never by shadow.

## Contrast (WCAG, computed 2026-11-30)

All pairings used by `styles.css`, verified programmatically — body text
floor is 4.5:1, and every pairing in use clears it:

| Pairing | Ratio |
|---|---|
| paper on bg | 19.68:1 |
| paper on card | 18.98:1 |
| paper-dim on bg | 13.91:1 |
| paper-dim on card | 13.42:1 |
| muted on bg | 6.33:1 |
| muted on card | 6.11:1 |
| acid on bg | 17.55:1 |
| acid-dim on bg | 10.10:1 |
| white on bg | 20.54:1 |

## Typography

| Role | Font | Notes |
|---|---|---|
| Display / headings | `"Noto Sans SC"` 900 | Page titles `clamp(40px,7vw,64px)`, line-height 1.05 |
| Body | `"Noto Sans SC"` 400/500/700 | 16px base, line-height 1.8–1.9 |
| Mono / meta | `"IBM Plex Mono"` 400/500/600 | Eyebrows, nav meta, dates, tags, footer; letter-spacing .14–.28em for labels |

Same two Google Fonts as the homepage, same weights. Mono is for labels and
data, never for body copy.

## Spacing & shape

- Base unit 4px; content wrap **980px** (the homepage's `.main-inner` width).
- Section gap ≈ 30px (hairline divider), card padding 22px, card gap 16px.
- Radius: cards and panels are **square (0)** — matching the homepage's
  cards. Nothing on the site exceeds 12px; the only round element is the
  footer status dot.
- Borders: 1px hairlines (`--line` / `--line-soft`), dashed for in-card
  separators. Cards carry the homepage's signature: a 28×2px acid tick at
  the top-left corner.

## Components

- **Navbar** (navbar.gallery pattern — slim static bar): sticky, `--bg` at
  88% + blur, hairline bottom border. Left: `◆ ONDVV .COM` wordmark linking
  to `index.html`. Right: 首页 / 关于 / 作品 / 日志 / 链接. The current page is
  acid with a 2px acid underline (`aria-current="page"`). On ≤760px it stacks:
  wordmark row, then a wrapped link row.
- **Footer** (footer.design pattern): three columns — 站点 (the five pages),
  外部 (X, GitHub, vov.cat, 邮箱), 状态 (`STATUS — ONLINE` + the site's
  disclaimer) — then a mono status line, a giant `ONDVV` wordmark in acid at
  13% opacity, and the © line carried over from the homepage:
  “© 2026 ONDVV.COM — All things belong to dreams & packets”.
- **Cards**: `--card` fill, `--line` border, acid corner tick, mono section
  heading (`01 / 简介 INTRO` style, acid with muted English suffix).
- **CTA cards**: black fill, hairline border, acid arrow; hover raises the
  border to full acid — the homepage's `.cta` behaviour.
- **Log entries**: mono acid-dim date column (118px) + title + one-line note,
  dashed hairline separators, reverse chronological.

## Do / Don't

- DO reuse the homepage's own words before writing new copy; the site speaks
  Chinese first, mono English only as labels.
- DO keep every page one click from 首页, and 首页 one click from every page.
- DON'T add a second accent colour, decorative gradients, drop shadows, or
  rounded "SaaS" cards.
- DON'T touch `index.html` — new pages link to it; it never links back by
  being edited (the navbar wordmark and 首页 item do the wayfinding).
- DON'T publish private infrastructure (no IPs, panels, or node details) —
  public projects and public links only.
