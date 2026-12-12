export interface PaletteSwatch {
  role: string;
  hex: string;
}

export interface DomainBlueprint {
  id: string;
  name: string;
  industries: string;
  readmeCues: string[];
  detectionKeywords: string[];
  visualPosture: string;
  typography: {
    display: string;
    body: string;
    mono: string;
  };
  fallbackPalette: PaletteSwatch[];
  essentialStructures: string[];
  antiPatterns: string[];
  promptDirective: string;
}

export interface DomainDetectionResult {
  blueprint: DomainBlueprint | null;
  matchedKeywords: string[];
  score: number;
  extractedColors: string[];
}

export const DOMAIN_BLUEPRINTS: DomainBlueprint[] = [
  {
    id: 'healthcare-hospitals',
    name: 'Healthcare & Hospitals',
    industries: 'Hospitals · Clinics · Telehealth · Patient Portals · Diagnostics',
    readmeCues: [
      'appointments',
      'departments',
      'clinicians',
      'triage',
      'patient portal',
      'HIPAA / privacy',
      'urgent care',
    ],
    detectionKeywords: [
      'hospital',
      'clinic',
      'patient',
      'doctor',
      'physician',
      'telehealth',
      'appointment',
      'triage',
      'medical',
      'healthcare',
      'pharmacy',
      'hipaa',
      'diagnosis',
      'radiology',
      'cardiology',
      'urgent care',
      'ehr',
      'nursing',
    ],
    visualPosture:
      'Calm, clinical clarity with generous whitespace, reassuring hierarchy, and large legible 16px+ body copy for anxious or accessibility-sensitive patients.',
    typography: {
      display: 'Plus Jakarta Sans / DM Sans',
      body: 'Public Sans / DM Sans (16px+)',
      mono: 'JetBrains Mono (lab values, dosages, dates)',
    },
    fallbackPalette: [
      { role: 'Canvas (60%)', hex: '#F8FAFC' },
      { role: 'Surface (30%)', hex: '#FFFFFF' },
      { role: 'Clinical Ink', hex: '#0F172A' },
      { role: 'Trusted Accent (10%)', hex: '#0F766E' },
    ],
    essentialStructures: [
      'Above-the-fold direct paths for Book Appointment, Find a Doctor / Department, Patient Portal, and Urgent Care info.',
      'Scannable clinician and department cards with clear credentials, clinic hours, and availability, no pill badge clutter.',
      'Forgiving multi-step intake and appointment forms with explicit field labels, 44px+ touch targets, and privacy reassurance.',
    ],
    antiPatterns: [
      'Dark neon cyberpunk themes or playful startup slang on medical pages',
      'Buried emergency contacts, low-contrast micro-text, or slow decorative hero animations',
      'Multi-badge clinician cards that obscure availability and booking actions',
    ],
    promptDirective:
      'Apply the Healthcare & Hospitals blueprint: prioritize calm clinical trust, 16px+ legibility, prominent appointment/department/urgent-care paths, and accessible intake forms while preserving any existing hospital brand assets.',
  },
  {
    id: 'marketing-agencies-saas',
    name: 'Marketing, Agencies & SaaS',
    industries: 'Digital Agencies · Product Launches · B2B/B2C Marketing · SaaS Dashboards',
    readmeCues: [
      'case studies',
      'services',
      'pricing tiers',
      'book a demo',
      'workspaces',
      'analytics',
      'onboarding',
    ],
    detectionKeywords: [
      'agency',
      'marketing',
      'case study',
      'case studies',
      'saas',
      'pricing',
      'book a demo',
      'lead generation',
      'conversion',
      'crm',
      'workspace',
      'campaign',
      'branding',
      'b2b',
      'dashboard',
      'analytics',
    ],
    visualPosture:
      'Editorial confidence and sharp conversion hierarchy on marketing sites; flat, single-elevation precision on SaaS dashboards.',
    typography: {
      display: 'Bricolage Grotesque / Fraunces / Plus Jakarta Sans',
      body: 'DM Sans (15px to 16px)',
      mono: 'JetBrains Mono (pricing, metrics, tables)',
    },
    fallbackPalette: [
      { role: 'Canvas (60%)', hex: '#FFFFFF' },
      { role: 'Surface (30%)', hex: '#F8FAFC' },
      { role: 'Primary Ink', hex: '#0F172A' },
      { role: 'Action Accent (10%)', hex: '#2563EB' },
    ],
    essentialStructures: [
      'Claim-to-proof adjacency: pair headline promises directly with concrete case-study outcomes or real product previews.',
      'Single-row top navigation with one unmistakable primary CTA (never competing equal-weight buttons).',
      'Concrete comparison pricing tables and SaaS workspaces with complete loading skeletons, empty states, and inline filters.',
    ],
    antiPatterns: [
      'Generic purple gradients, sparkle icons, and fake 98/100 innovation scorecards',
      'Nested bordered cards inside cards or promotional modals firing on page arrival',
      'Vague buzzword copy disconnected from real customer proof',
    ],
    promptDirective:
      'Apply the Marketing, Agencies & SaaS blueprint: enforce claim-to-proof adjacency, single-CTA focus, clean editorial or dashboard hierarchy, and zero AI-slop clichés while preserving existing brand tokens.',
  },
  {
    id: 'energy-industrial-climate',
    name: 'Energy, Industrial & Climate Tech',
    industries: 'Utilities · Solar & Wind · EV Grid · Manufacturing · Engineering · Climate',
    readmeCues: [
      'megawatts / kWh',
      'grid / substations',
      'carbon / tCO2e',
      'fleet telemetry',
      'ISO / compliance',
      'field ops',
    ],
    detectionKeywords: [
      'energy',
      'solar',
      'wind',
      'grid',
      'substation',
      'megawatt',
      'kwh',
      'mwh',
      'battery',
      'climate',
      'carbon',
      'emissions',
      'utility',
      'manufacturing',
      'industrial',
      'telemetry',
      'ev charging',
      'renewable',
    ],
    visualPosture:
      'Grounded technical authority, crisp structural grids, explicit measurement units, and effortless outdoor/tablet readability for field engineers.',
    typography: {
      display: 'Manrope / Archivo',
      body: 'Public Sans',
      mono: 'IBM Plex Mono / JetBrains Mono (tabular-nums)',
    },
    fallbackPalette: [
      { role: 'Canvas (60%)', hex: '#F5F6F4' },
      { role: 'Surface (30%)', hex: '#FFFFFF' },
      { role: 'Charcoal Ink', hex: '#111827' },
      { role: 'Industrial Accent (10%)', hex: '#166534' },
    ],
    essentialStructures: [
      'Explicit units, timeframes, and site context on every metric (MWh, kW, tCO2e, uptime window).',
      'Structured technical specification tables, compliance/safety documentation links, and clean alert severity filters.',
      'High-contrast controls with text-paired warning/fault states (never color-only telemetry).',
    ],
    antiPatterns: [
      'Glossy pastel eco illustrations detached from real engineering metrics',
      'Unlabelled charts, non-tabular jumping numbers, or fake live ping tickers',
      'Low-contrast dark text that breaks legibility on field tablets',
    ],
    promptDirective:
      'Apply the Energy, Industrial & Climate Tech blueprint: emphasize technical authority, explicit units with tabular numerals, structured spec tables, and color-independent fault states while preserving existing brand identity.',
  },
  {
    id: 'ecommerce-fintech-hospitality',
    name: 'E-Commerce, FinTech & Hospitality',
    industries: 'Online Retail · Marketplaces · Banking & Payments · Hotels · Restaurants',
    readmeCues: [
      'catalog / SKU',
      'cart / checkout',
      'balances / ledger',
      'transfers / payouts',
      'reservations',
      'reviews',
    ],
    detectionKeywords: [
      'ecommerce',
      'e-commerce',
      'checkout',
      'shopping cart',
      'storefront',
      'catalog',
      'sku',
      'fintech',
      'banking',
      'ledger',
      'payments',
      'invoice',
      'hotel',
      'hospitality',
      'reservation',
      'booking',
      'restaurant',
      'wallet',
    ],
    visualPosture:
      'Imagery-forward editorial warmth for retail & hospitality; bank-grade calm and unmistakable transaction clarity for FinTech.',
    typography: {
      display: 'Playfair Display / Fraunces (retail) or Plus Jakarta Sans (fintech)',
      body: 'DM Sans',
      mono: 'JetBrains Mono (prices, currency, balances)',
    },
    fallbackPalette: [
      { role: 'Canvas (60%)', hex: '#FAFAF9' },
      { role: 'Surface (30%)', hex: '#FFFFFF' },
      { role: 'Primary Ink', hex: '#1C1917' },
      { role: 'Brand Accent (10%)', hex: '#1E3A5F' },
    ],
    essentialStructures: [
      'Spacious, uncluttered catalog/booking grids with clear pricing, availability, and verified review proximity.',
      'Vertically aligned tabular currency figures, inline fee transparency, and unmistakable cart/transfer summaries.',
      'Strict double-submit protection and explicit in-app confirmation steps for payments, transfers, and cancellations.',
    ],
    antiPatterns: [
      'Overcrowded everything-store walls packed with promo badges and countdown timers',
      'Misaligned decimal prices, hidden checkout fees, or broken external product photos',
      'Ambiguous destructive payment or reservation buttons without in-flight locks',
    ],
    promptDirective:
      'Apply the E-Commerce, FinTech & Hospitality blueprint: prioritize imagery/gallery breathing room or bank-grade ledger alignment, strict tabular currency figures, transparent summaries, and double-submit protection while preserving existing brand assets.',
  },
  {
    id: 'education-gov-devtools',
    name: 'Education, Government & Developer Tools',
    industries: 'EdTech · Universities · Public Services · Docs Portals · CLIs & APIs',
    readmeCues: [
      'courses / curriculum',
      'admissions / eligibility',
      'public forms',
      'API reference',
      'SDK / CLI',
      'webhooks / logs',
    ],
    detectionKeywords: [
      'university',
      'school',
      'course',
      'curriculum',
      'student',
      'learning',
      'edtech',
      'government',
      'civic',
      'public service',
      'developer',
      'sdk',
      'cli',
      'documentation',
      'api reference',
      'agent skill',
      'linter',
      'auditor',
    ],
    visualPosture:
      'Maximum scannability, zero-friction information architecture, plain human language, and exemplary WCAG AA/AAA keyboard accessibility.',
    typography: {
      display: 'Plus Jakarta Sans / Manrope',
      body: 'DM Sans / Public Sans',
      mono: 'JetBrains Mono (CLI, code blocks, schemas)',
    },
    fallbackPalette: [
      { role: 'Canvas (60%)', hex: '#F8FAFC' },
      { role: 'Surface (30%)', hex: '#FFFFFF' },
      { role: 'Primary Ink', hex: '#0F172A' },
      { role: 'Focus Accent (10%)', hex: '#0F172A' },
    ],
    essentialStructures: [
      'Clear wayfinding with persistent sidebar or breadcrumbs, instant client-side search, and direct task entry points.',
      'Copyable code/CLI blocks with explicit confirmation feedback and step-by-step progress cues on forms or lessons.',
      'Plain-language inline form validation tied to inputs and complete keyboard navigation including Escape handling.',
    ],
    antiPatterns: [
      'Dense wall-of-text pages or bureaucratic/roleplay jargon labels',
      'Stripped keyboard focus outlines or hidden navigation on mobile viewports',
      'Decorative animations slowing down documentation reading or form completion',
    ],
    promptDirective:
      'Apply the Education, Government & Developer Tools blueprint: prioritize plain language, effortless wayfinding/search, exemplary WCAG AA/AAA keyboard accessibility, and clean scannable hierarchy while preserving existing brand tokens.',
  },
];

const HEX_RE = /#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g;

function normalizeHex(raw: string): string {
  const clean = raw.slice(1);
  const full =
    clean.length === 3
      ? `${clean[0]}${clean[0]}${clean[1]}${clean[1]}${clean[2]}${clean[2]}`
      : clean;
  return `#${full.toUpperCase()}`;
}

function isChromaticBrandColor(hex: string): boolean {
  const clean = hex.slice(1);
  if (clean.length !== 6) return false;
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  return Math.max(r, g, b) - Math.min(r, g, b) >= 28;
}

export function extractBrandColorsFromText(text: string, limit = 6): string[] {
  const counts = new Map<string, number>();
  const matches = text.match(HEX_RE) ?? [];
  for (const m of matches) {
    const normalized = normalizeHex(m);
    if (!isChromaticBrandColor(normalized)) continue;
    counts.set(normalized, (counts.get(normalized) ?? 0) + 1);
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([hex]) => hex);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function detectDomainFromText(text: string): DomainDetectionResult {
  const lower = text.toLowerCase();
  const extractedColors = extractBrandColorsFromText(text);

  let best: DomainBlueprint | null = null;
  let bestMatches: string[] = [];

  for (const blueprint of DOMAIN_BLUEPRINTS) {
    const matched = blueprint.detectionKeywords.filter((kw) =>
      new RegExp(`\\b${escapeRegExp(kw)}\\b`, 'i').test(lower),
    );
    if (matched.length > bestMatches.length) {
      best = blueprint;
      bestMatches = matched;
    }
  }

  return {
    blueprint: best,
    matchedKeywords: bestMatches.slice(0, 8),
    score: bestMatches.length,
    extractedColors,
  };
}
