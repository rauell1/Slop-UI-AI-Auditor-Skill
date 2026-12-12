# Performance, SEO & Core Web Vitals Audit Checklist

Use this reference during **Phase 4** of `slop-ui-ai-auditor` alongside
`references/ui-ux-audit.md` for web applications, marketing sites, storefronts,
and public portals.

---

## 1. Core Web Vitals (LCP, CLS & INP)

- [ ] **Largest Contentful Paint (LCP) priority:** Ensure the primary above-the-
  fold hero image or headline renders immediately, never hide hero content
  behind scroll-reveal animations, client-only auth spinners, or `loading="lazy"`
  on the LCP image. Preload critical hero assets where appropriate.
- [ ] **Cumulative Layout Shift (CLS) stability:** Reserve explicit dimensions
  or `aspect-ratio` containers on images, videos, embeds, charts, and async
  skeletons so content never jumps when media or data finishes loading.
- [ ] **Interaction to Next Paint (INP) responsiveness:** Keep click, filter,
  and input handlers fast (`<= 200ms`). Avoid heavy synchronous parsing or large
  unmemoized table recalculations on every keystroke; debounce expensive search
  or offload heavy work cleanly.
- [ ] **Compositor-only animations:** Animate only `transform`, `opacity`, or
  `filter`, never animate layout geometry (`width`, `height`, `top`, `left`,
  `margin`) during scroll or hover.

---

## 2. Assets, Fonts & Bundle Hygiene

- [ ] **Image sizing & lazy loading:** Serve appropriately sized modern formats
  (WebP/AVIF/compressed JPEG) rather than multi-megabyte raw PNGs. Apply
  `loading="lazy"` and `decoding="async"` to below-the-fold images, and verify
  every `<img>` has descriptive `alt` text (or `alt=""` if purely decorative).
- [ ] **Font loading without layout flash:** Use `display=swap` on external
  web fonts, preconnect to font origins, and limit active font families to the
  2+1 rule so font payloads never delay first paint.
- [ ] **Non-blocking scripts & code splitting:** Add `defer` or `async` (or
  `type="module"`) to external `<script>` tags in `<head>`. Lazy-load heavy
  secondary routes, editors, charts, or 3D scenes instead of bundling them into
  the initial landing chunk.
- [ ] **Prune unused libraries & CSS:** Remove unused packages left behind by
  earlier iterations, heavy moment/icon barrel imports, and dead CSS rules
  inflating transfer size.

---

## 3. SEO, Metadata & Semantic Crawlability

- [ ] **Unique title & meta description:** Verify every public page sets a
  clear, accurate `<title>` and `<meta name="description">` matching actual page
  content, never leftover scaffold defaults (`Vite App`, `React App`,
  `My App`).
- [ ] **Viewport & social share metadata:** Confirm `<meta name="viewport" content="width=device-width, initial-scale=1.0">`
  is present along with OpenGraph (`og:title`, `og:description`, `og:type`) and
  canonical URLs on public marketing or content pages.
- [ ] **Semantic headings & landmark structure:** Use one `<h1>` per page
  followed by sequential `<h2>`/`<h3>` hierarchy inside semantic `<header>`,
  `<nav>`, `<main>`, and `<footer>` landmarks so search crawlers and screen
  readers parse content cleanly.
- [ ] **Crawlable links & status codes:** Use real `<a href="...">` elements
  for internal navigation (not JavaScript-only `onClick` divs), provide a clean
  404 page for unknown routes, and include `robots.txt` / `sitemap.xml` on
  public production websites.
