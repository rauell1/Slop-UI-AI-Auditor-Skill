# 21st-Century UI/UX Audit & Design System Upgrade Playbook

Use this reference during **Phase 4** of `slop-ui-ai-auditor` whenever the
repository includes web, desktop, or mobile interfaces (React, Vue, Svelte,
Angular, Next.js, plain HTML/CSS, React Native, Flutter, SwiftUI, Jetpack
Compose). Pair it with `references/domain-design-blueprints.md` so every
redesign fits the project's actual industry and audience rather than a generic
template.

---

## 0. README-First Domain & Brand Alignment

- [ ] **Read README & product copy before redesigning:** Inspect `README.md`,
  page titles, route names, and domain entities first to identify the exact
  industry (e.g., hospital, marketing agency, energy platform, storefront,
  fintech, developer tool) and select the matching blueprint in
  `references/domain-design-blueprints.md`.
- [ ] **Preserve existing brand assets, synthesize when absent:** Keep real
  logos, brand voice, and intentional brand colors if already defined in the
  repo, harmonizing them into clean 60-30-10 tokens with WCAG AA contrast. Only
  generate a fresh domain-native palette when no brand system exists.
- [ ] **Prioritize industry-critical user journeys:** Elevate the primary tasks
  that matter most to that domain above the fold (for example, appointment &
  department access for hospitals, claim-to-proof case studies for marketing,
  and unit-labeled telemetry & specs for energy platforms).

---

## 1. 21st-Century Design System Elevation

When an interface looks generic, cluttered, or inconsistent, establish a clear
visual system using the project's existing styling stack (CSS variables,
Tailwind theme tokens, or design tokens):

### 1.1 Intentional Typography & Hierarchy
- [ ] **Characterful 2+1 font pairing:** Replace lazy default system stacks or
  clashing mixed fonts with at most two intentional font families (1 crisp
  display/heading face + 1 highly legible body face) plus 1 monospace face
  strictly for code, metrics, and tabular data.
- [ ] **Disciplined type scale & measure:** Establish clear visual contrast
  between page titles, section headings, body prose (`15px to 16px`, `1.5 to 1.7`
  line height, `65 to 75ch` max measure), and muted metadata (`12px to 13px`). Apply
  `text-wrap: balance` to display headings to prevent single-word orphans.
- [ ] **Tabular numerals for data:** Enforce `font-variant-numeric: tabular-nums`
  (or monospace figures) on all tables, KPIs, prices, timers, and counters so
  columns align cleanly and never jitter during live updates.

### 1.2 Color Discipline & Surface Craft
- [ ] **60-30-10 color allocation:** Allocate 60% to a calm neutral canvas, 30%
  to structural surfaces and subtle `1px` hairlines, and 10% to a single
  high-intent accent reserved for primary actions and active states. Keep
  neutrals cohesively tinted (either cool or warm, never muddled).
- [ ] **Single-elevation depth & whitespace rhythm:** Replace nested bordered
  cards inside cards and heavy drop shadows with flat single-elevation surfaces,
  generous outer padding (`>=` inner child gap), and clean hairline dividers.
- [ ] **Complete light/dark theme pairing:** In dual-theme apps, verify every
  wrapper, card, table, modal, input, and popover pairs both light and dark
  surface/text/border tokens without brittle `!important` inversion hacks.

### 1.3 Anti-Slop Visual Restraint
- [ ] **Eliminate static pill & badge clutter:** Render static metadata
  (categories, dates, tags, counts, read times) as clean unboxed typography
  with subtle separators (`·`, `/`) rather than rounded pill boxes. Reserve
  segmented/button styling strictly for real interactive filter controls.
- [ ] **Remove mechanical & decorative noise:** Strip code-comment section
  headers (`// 01`), fake system status tickers, decorative pulsing dots on
  static text, thick colored left accent bars (`border-l-4`), low-opacity
  background watermarks, and unverified external placeholder image URLs.
- [ ] **Clean navigation & focal clarity:** Keep top navigation bars single-row
  and uncluttered (clear brand mark, concise single-line links, one primary
  CTA). Give every viewport one clear visual anchor rather than competing equal
  banners.

---

## 2. Responsive Layout & CSS Integrity

- [ ] **Zero horizontal overflow across viewports:** Verify mobile (`360px to 390px`),
  tablet (`768px`), and desktop (`1280px to 1440px`) widths. Fix rigid pixel widths,
  flex/grid children missing `min-w-0`, and wide tables/code blocks lacking
  `overflow-x-auto`.
- [ ] **No clipped, overlapping, or oversized sticky chrome:** Inspect sticky
  headers, drawers, modals, and tooltips for z-index collisions, clipped text,
  or fixed chrome consuming more than `15%` of mobile viewport height.
- [ ] **Single-line control discipline:** Prevent awkward two-line wrapping on
  nav links, tabs, and buttons via `whitespace-nowrap shrink-0` (or `truncate`
  with `min-w-0` for dynamic labels).
- [ ] **Prune CSS bloat & specificity wars:** Consolidate giant or duplicated
  stylesheets (`> 450` lines), eliminate dead selectors, replace ad-hoc magic
  pixel values with shared tokens, and unwind cascading `!important` overrides.

---

## 3. UX & Async State Completeness

Every data-driven view and interactive mutation must handle the full user
journey gracefully:

- [ ] **Layout-stable loading states:** Show intentional spinners or skeletons
  matching final row/card geometry so content never flashes `undefined` or jumps
  layout when async data arrives.
- [ ] **Actionable empty states:** When lists, tables, or search filters return
  zero items, explain clearly why nothing appears and offer a direct recovery
  action (e.g. `"Clear filters"` or `"Create first item"`).
- [ ] **Scoped error states with recovery:** Surface plain-language errors near
  the affected component with a working retry or dismiss action, never a silent
  blank screen or raw stack trace.
- [ ] **Double-submit guards & mutation sync:** Disable submit, payment, AI
  generation, and destructive buttons while requests are in flight with clear
  pending labels (`"Saving..."`), sync state cleanly after mutations, and roll
  back optimistic updates on failure.
- [ ] **Non-blocking confirmations & inline validation:** Use accessible in-app
  confirmation dialogs or undo patterns instead of `window.alert`/`window.confirm`.
  Show inline field-level form validation tied via `aria-describedby` while
  preserving user input on error.

---

## 4. Accessibility, Keyboard & Interaction Craft

- [ ] **WCAG AA contrast & non-color signaling:** Ensure normal text meets
  `>= 4.5:1` and large text/UI borders meet `>= 3:1` contrast. Always pair
  semantic status colors (error, warning, success) with explicit text or icons.
- [ ] **Native semantics & accessible names:** Associate every `<input>`,
  `<select>`, and `<textarea>` with a `<label>` (or `aria-label`). Give
  icon-only buttons explicit `aria-label` attributes, and use `<button>`/`<a>`
  rather than clickable `<div>` elements.
- [ ] **Visible keyboard focus & touch targets:** Never strip focus outlines
  without a high-contrast `:focus-visible` ring. Keep interactive targets
  `>= 40px` on desktop and `>= 44px` on mobile with comfortable spacing.
- [ ] **Modal keyboard lifecycle & motion budgets:** Manage focus inside open
  modals/drawers, close cleanly on `Escape`, restore focus on close, animate
  only compositor properties (`transform`, `opacity`) within `<= 200ms`, and
  respect `prefers-reduced-motion`.
- [ ] **Zero dead clicks & plain human copy:** Verify every visible control has
  a real working handler, remove spurious unwired icons, and write plain,
  task-oriented labels users understand immediately.
