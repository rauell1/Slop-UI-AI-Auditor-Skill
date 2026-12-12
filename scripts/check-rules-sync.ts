import rulesJson from '../skills/slop-ui-ai-auditor/rules/rules.json';
import { LOADED_LINE_RULE_IDS } from '../src/lib/slopScanner';
import { LOADED_TAINT_RULE_IDS } from '../src/lib/requestTaint';

const PYTHON_NAMED_GROUP_RE = /\(\?P</;
const POSSESSIVE_QUANTIFIER_RE = /(?<!\\)(?:[*+?]|\{\d+(?:,\d*)?\})\+/;
const VALID_SEVERITIES = new Set(['Critical', 'High', 'Medium', 'Low']);

interface PatternCheck {
  label: string;
  pattern: string;
  flags: string;
}

const checks: PatternCheck[] = [];

for (const [key, pattern] of Object.entries(rulesJson.shared_patterns)) {
  checks.push({ label: `shared_patterns.${key}`, pattern, flags: '' });
}

for (const entry of rulesJson.line_rules) {
  if (!VALID_SEVERITIES.has(entry.severity)) {
    throw new Error(`Invalid severity on line_rule ${entry.rule_id}: ${entry.severity}`);
  }
  if (!entry.message.trim() || !entry.remediation.trim()) {
    throw new Error(`Missing message or remediation on line_rule ${entry.rule_id}`);
  }
  checks.push({
    label: `line_rules[${entry.rule_id}].pattern`,
    pattern: entry.pattern,
    flags: entry.flags ?? '',
  });
  if ('ts_pattern' in entry && entry.ts_pattern) {
    checks.push({
      label: `line_rules[${entry.rule_id}].ts_pattern`,
      pattern: entry.ts_pattern,
      flags: entry.flags ?? '',
    });
  }
}

for (const lang of ['js', 'py'] as const) {
  rulesJson.taint_sinks[lang].forEach((entry, idx) => {
    if (!VALID_SEVERITIES.has(entry.severity)) {
      throw new Error(`Invalid severity on taint_sinks.${lang}[${idx}]: ${entry.severity}`);
    }
    if (!entry.message.trim() || !entry.remediation.trim()) {
      throw new Error(`Missing message or remediation on taint_sinks.${lang}[${idx}]`);
    }
    const labelBase = `taint_sinks.${lang}[${idx}:${entry.rule_id}]`;
    checks.push({ label: `${labelBase}.pattern`, pattern: entry.pattern, flags: entry.flags ?? '' });
    const record = entry as Record<string, unknown>;
    for (const field of ['require', 'require_raw', 'skip_if', 'skip_if_raw', 'extra_sanitizer']) {
      const value = record[field];
      if (typeof value === 'string' && value.length > 0) {
        const flags = typeof record[`${field}_flags`] === 'string' ? (record[`${field}_flags`] as string) : '';
        checks.push({ label: `${labelBase}.${field}`, pattern: value, flags });
      }
    }
  });
}

interface LangTaintJson {
  comment: string;
  scope: string;
  assign: string[];
  param_sources?: string[];
  sources: string;
  sanitizers: string;
  blank?: string[];
  sinks: { rule_id: string; pattern: string; require_raw?: string }[];
}
const langTaint = (rulesJson as unknown as { lang_taint?: Record<string, LangTaintJson> }).lang_taint ?? {};
const jsSinkIds = new Set(rulesJson.taint_sinks.js.map((entry) => entry.rule_id));
let langSinkCount = 0;
for (const [lang, cfg] of Object.entries(langTaint)) {
  const add = (label: string, pattern: string) => checks.push({ label: `lang_taint.${lang}.${label}`, pattern, flags: '' });
  add('comment', cfg.comment);
  add('scope', cfg.scope);
  add('sources', cfg.sources);
  add('sanitizers', cfg.sanitizers);
  cfg.assign.forEach((p, i) => add(`assign[${i}]`, p));
  (cfg.param_sources ?? []).forEach((p, i) => add(`param_sources[${i}]`, p));
  (cfg.blank ?? []).forEach((p, i) => add(`blank[${i}]`, p));
  cfg.sinks.forEach((sink, i) => {
    if (!jsSinkIds.has(sink.rule_id)) throw new Error(`lang_taint.${lang}.sinks[${i}] uses ${sink.rule_id}, which has no JS taint sink`);
    add(`sinks[${i}:${sink.rule_id}].pattern`, sink.pattern);
    if (sink.require_raw) add(`sinks[${i}:${sink.rule_id}].require_raw`, sink.require_raw);
    langSinkCount += 1;
  });
}

for (const check of checks) {
  if (PYTHON_NAMED_GROUP_RE.test(check.pattern)) {
    throw new Error(`${check.label} uses Python-only (?P<...>) syntax`);
  }
  if (POSSESSIVE_QUANTIFIER_RE.test(check.pattern)) {
    throw new Error(`${check.label} uses non-portable possessive quantifier syntax`);
  }
  new RegExp(check.pattern, check.flags);
}

const expectedLineIds = rulesJson.line_rules
  .filter((entry) => ('engine' in entry ? entry.engine !== 'py' : true))
  .map((entry) => entry.rule_id);
if (JSON.stringify(LOADED_LINE_RULE_IDS) !== JSON.stringify(expectedLineIds)) {
  throw new Error(
    `TS LOADED_LINE_RULE_IDS mismatch: expected ${JSON.stringify(expectedLineIds)}, got ${JSON.stringify(LOADED_LINE_RULE_IDS)}`,
  );
}

const expectedJsSinks = rulesJson.taint_sinks.js.map((entry) => entry.rule_id);
if (JSON.stringify(LOADED_TAINT_RULE_IDS.js) !== JSON.stringify(expectedJsSinks)) {
  throw new Error(
    `TS LOADED_TAINT_RULE_IDS.js mismatch: expected ${JSON.stringify(expectedJsSinks)}, got ${JSON.stringify(LOADED_TAINT_RULE_IDS.js)}`,
  );
}

const expectedPySinks = rulesJson.taint_sinks.py.map((entry) => entry.rule_id);
if (JSON.stringify(LOADED_TAINT_RULE_IDS.py) !== JSON.stringify(expectedPySinks)) {
  throw new Error(
    `TS LOADED_TAINT_RULE_IDS.py mismatch: expected ${JSON.stringify(expectedPySinks)}, got ${JSON.stringify(LOADED_TAINT_RULE_IDS.py)}`,
  );
}

console.log(
  `RULES_SYNC_OK: ${checks.length} regex patterns compiled in V8; ` +
    `${LOADED_LINE_RULE_IDS.length} line rules, ${LOADED_TAINT_RULE_IDS.js.length} JS sinks, ` +
    `${LOADED_TAINT_RULE_IDS.py.length} Python sinks synced with rules.json; ` +
    `${langSinkCount} sinks in ${Object.keys(langTaint).length} other languages.`,
);
