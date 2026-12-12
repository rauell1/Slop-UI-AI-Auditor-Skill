# Domain-Adaptive 21st-Century Redesign Blueprints

Use this reference during **Phase 1** and **Phase 4** of `slop-ui-ai-auditor`
before making visual or layout changes to any frontend or mobile project. Never
force one generic aesthetic onto every repository: read the project context first
and tailor the 21st-century design system to the real industry and audience.

---

## 0. Mandatory Pre-Redesign Discovery Gate

Before touching styles, layouts, or components, build a concise **Domain & Brand
Brief** by reading:
1. `README.md`, `package.json` / `metadata.json`, `index.html` `<title>` and
   meta tags, and any product docs or pitch copy.
2. Primary route names, navigation labels, headings, and domain entities (e.g.
   `patients`, `appointments`, `kilowatts`, `case-studies`, `checkout`,
   `ledger`, `courses`).
3. Existing brand assets: logos/SVGs, CSS custom properties, theme files, and
   brand guidelines.

### Brand Preservation Rule (Non-Negotiable)
- **If existing brand assets or palette tokens exist:** Preserve the logo,
  brand voice, and primary brand colors. Harmonize them into a disciplined
  60-30-10 system (calm neutral canvas, restrained structural surfaces, focused
  brand accent) with WCAG AA contrast, never erase an established identity.
- **If no brand palette exists (default template, unstyled scaffold, or clashing
  AI colors):** Synthesize a cohesive, domain-native palette and 2+1 typography
  pairing using the matching industry blueprint below.

---

## 1. Healthcare & Hospitals
*Applies to: Hospitals, clinics, telehealth, patient portals, medical labs, diagnostics, and pharmacy apps.*

- [ ] **Domain Discovery Cues:** Appointments, departments, clinicians, triage,
  patient records, insurance/billing, emergency contacts, HIPAA/privacy notices.
- **Visual Posture:** Calm, clinical clarity, unhurried whitespace, high
  accessibility (target WCAG AA+ / large legible body text `16px+`).
- **Fallback Palette & Typography:** Crisp white or soft cool-alabaster canvas,
  deep slate ink (`#0F172A`), calm clinical teal or trusted navy accent
  (`#0F766E` / `#1D4ED8`), semantic red reserved strictly for urgent/emergency
  alerts. Pair `Plus Jakarta Sans` or `DM Sans` headings with `Public Sans` or
  `DM Sans` body and `JetBrains Mono` for lab values, dosages, and dates.
- **Essential Layout & UX Structures:**
  - Immediate above-the-fold paths for primary patient tasks: **Book Appointment**,
    **Find a Doctor / Department**, **Patient Portal**, and unobtrusive **Urgent
    Care / Emergency Info**.
  - Scannable clinician/department cards with plain credentials, availability,
    and location, never cluttered badge soup.
  - Calm, forgiving multi-step intake and booking forms with clear labels,
    large touch targets (`>= 44px`), and explicit privacy reassurance.
- **Anti-Patterns to Eliminate:** Dark neon cyberpunk themes, playful startup
  slang, tiny low-contrast gray text, buried contact/emergency numbers, and
  bloated marketing animations that slow down anxious patients.

---

## 2. Marketing, Agencies & SaaS
*Applies to: Digital agencies, B2B/B2C product launches, SaaS marketing sites, and web application dashboards.*

- [ ] **Domain Discovery Cues:** Case studies, services, pricing tiers, demos,
  product tours, workspaces, metrics, onboarding, and lead capture forms.
- **Visual Posture:** Editorial confidence and crisp hierarchy for marketing
  pages; high-signal, low-clutter precision for SaaS dashboards.
- **Fallback Palette & Typography:** Clean light canvas (`#FFFFFF` / `#F8FAFC`)
  or deep ink slate (`#0B1120`) for technical SaaS, paired with one crisp
  high-intent brand accent. Pair `Bricolage Grotesque`, `Plus Jakarta Sans`, or
  `Fraunces` (editorial agencies) with `DM Sans` body and `JetBrains Mono`
  (`tabular-nums`) for pricing, metrics, and dashboards.
- **Essential Layout & UX Structures:**
  - **Claim-to-proof adjacency:** Place concrete case-study outcomes, client
    proof, or interactive product previews immediately adjacent to headline
    claims.
  - Single-row top navigation with one clear primary CTA (`Book a Demo` or
    `Start Free`), never competing equal-weight buttons.
  - Transparent pricing tables comparing concrete limits/deliverables rather
    than vague buzzwords; SaaS workspaces with clean sidebar/top-bar framing and
    complete loading/empty/error states.
- **Anti-Patterns to Eliminate:** Generic purple gradients, floating fake
  innovation scoreboards (`98/100`), buzzword filler copy, nested cards inside
  cards, and popups firing immediately on page load.

---

## 3. Energy, Industrial & Climate Tech
*Applies to: Utilities, solar/wind/grid monitoring, EV infrastructure, manufacturing, engineering firms, and climate analytics.*

- [ ] **Domain Discovery Cues:** Megawatts/kWh, substations, carbon metrics,
  fleet/asset telemetry, compliance/ISO standards, field operations, specs.
- **Visual Posture:** Grounded technical authority, structural grid alignment,
  industrial precision, and effortless data legibility.
- **Fallback Palette & Typography:** High-clarity cool stone/slate light canvas
  (or controlled dark control-room canvas for live telemetry consoles), charcoal
  typography, grounded forest/industrial green or deep steel-blue accent, and
  strict semantic amber/red only for operational warnings and faults. Pair
  `Manrope` or `Archivo` headings with `Public Sans` body and `IBM Plex Mono` /
  `JetBrains Mono` (`tabular-nums`) for all readings and units.
- **Essential Layout & UX Structures:**
  - Explicit units, timeframes, and geographic/site context on every metric
    (`MWh`, `tCO2e`, `kW`, `99.94% uptime over 12 months`).
  - Clean specification tables, schematic/system diagrams, safety/compliance
    documentation links, and scannable operational alert filters.
  - High-contrast outdoor/tablet readability for field engineers (clear labels,
    large tap zones, zero reliance on color alone).
- **Anti-Patterns to Eliminate:** Glossy pastel "eco" illustrations with zero
  real data, unlabelled charts, fluctuating non-tabular numbers, or decorative
  fake live telemetry tickers.

---

## 4. E-Commerce, FinTech & Hospitality
*Applies to: Online retail, marketplaces, banking/payments/ledgers, invoicing, hotels, restaurants, and travel booking.*

- [ ] **Domain Discovery Cues:** Catalog/SKUs, cart/checkout, balances,
  transactions, transfers, room/table reservations, dates, guests, reviews.
- **Visual Posture:**
  - *E-Commerce & Hospitality:* Imagery-forward editorial warmth, generous
    product breathing room, effortless browsing and booking.
  - *FinTech:* Bank-grade calm, scannable ledger alignment, unmistakable trust
    and confirmation clarity on money movement.
- **Fallback Palette & Typography:** Neutral gallery canvas (`#FFFFFF` /
  `#FAFAF9` for retail/hospitality; `#F8FAFC` for FinTech), crisp dark ink, and
  one restrained accent (deep forest, navy, or warm espresso, matching brand).
  Pair `Playfair Display` or `Fraunces` (editorial hospitality/luxury retail) or
  `Plus Jakarta Sans` (FinTech/modern commerce) with `DM Sans` body and strict
  `tabular-nums` monospace for every price, currency, balance, and fee.
- **Essential Layout & UX Structures:**
  - Uncluttered catalog grids (never overcrowded "everything store" walls),
    clear pricing/availability, obvious cart/booking summary, and inline fee
    transparency before confirmation.
  - Explicit double-submit protection and confirmation steps on checkout,
    transfers, and cancellations.
  - Verified review/policy proximity next to purchase or booking actions.
- **Anti-Patterns to Eliminate:** Hidden fees, misaligned currency decimals,
  cramped multi-badge product cards, broken stock/external placeholder images,
  and ambiguous destructive payment or booking actions.

---

## 5. Education, Government & Developer Tools
*Applies to: Learning platforms, university/school sites, civic/public services, documentation portals, CLIs, APIs, and dev consoles.*

- [ ] **Domain Discovery Cues:** Courses, curricula, admissions, public forms,
  eligibility/services, API docs, SDK references, logs, webhooks, tokens.
- **Visual Posture:** Maximum scannability, zero-friction information
  architecture, plain human language, and exemplary accessibility (target WCAG
  AA/AAA contrast and full keyboard navigation).
- **Fallback Palette & Typography:** Clean light reading canvas (`#FFFFFF` /
  `#F8FAFC`) with crisp hairline borders and high-contrast ink; dark code blocks
  only where code or terminal output appears. Pair `Plus Jakarta Sans` or
  `Manrope` headings with `DM Sans` or `Public Sans` prose and `JetBrains Mono`
  for commands, code snippets, and API schemas.
- **Essential Layout & UX Structures:**
  - Clear wayfinding: persistent sidebar or breadcrumbs, live search/filtering,
    short scannable sections, and direct task entry points (e.g. `Apply Now`,
    `Check Eligibility`, `Quickstart`, `API Reference`).
  - Copyable code/CLI blocks with explicit feedback, step-by-step progress cues
    on multi-page forms/lessons, and plain-language validation errors.
- **Anti-Patterns to Eliminate:** Wall-of-text paragraphs, bureaucratic or
  roleplay jargon, hidden search/navigation on mobile, stripped keyboard focus
  rings, and decorative animations interfering with reading or task completion.
