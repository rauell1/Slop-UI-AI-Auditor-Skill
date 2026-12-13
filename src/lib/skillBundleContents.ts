import skillMdRaw from '../../skills/slop-ui-ai-auditor/SKILL.md?raw';
import aiSlopRefRaw from '../../skills/slop-ui-ai-auditor/references/ai-and-slop-audit.md?raw';
import securityApiRefRaw from '../../skills/slop-ui-ai-auditor/references/security-and-api-audit.md?raw';
import uiUxRefRaw from '../../skills/slop-ui-ai-auditor/references/ui-ux-audit.md?raw';
import domainBlueprintsRefRaw from '../../skills/slop-ui-ai-auditor/references/domain-design-blueprints.md?raw';
import perfSeoRefRaw from '../../skills/slop-ui-ai-auditor/references/performance-and-seo-audit.md?raw';
import scanScriptRaw from '../../skills/slop-ui-ai-auditor/scripts/scan_slop.py?raw';
import rulesJsonRaw from '../../skills/slop-ui-ai-auditor/rules/rules.json?raw';
import benchmarkScriptRaw from '../../skills/slop-ui-ai-auditor/scripts/benchmark_scanner.py?raw';
import runtimeVerifierRaw from '../../skills/slop-ui-ai-auditor/scripts/verify_runtime.mjs?raw';
import licenseTxtRaw from '../../skills/slop-ui-ai-auditor/LICENSE.txt?raw';

/**
 * Lazy-loaded raw file contents for the skill package.
 * Imported dynamically only when the File Explorer opens or the user downloads the .zip bundle,
 * keeping the main entry chunk lean and well under the 500 kB Vite limit.
 */
export const SKILL_FILE_CONTENTS: Record<string, string> = {
  'skill-md': skillMdRaw,
  'ref-security-api': securityApiRefRaw,
  'ref-domain-blueprints': domainBlueprintsRefRaw,
  'ref-ui-ux': uiUxRefRaw,
  'ref-perf-seo': perfSeoRefRaw,
  'ref-ai-slop': aiSlopRefRaw,
  'rules-json': rulesJsonRaw,
  'script-scan': scanScriptRaw,
  'script-benchmark': benchmarkScriptRaw,
  'script-runtime-verify': runtimeVerifierRaw,
  'license-txt': licenseTxtRaw,
};
