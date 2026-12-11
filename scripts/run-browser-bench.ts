import { runClientBenchmark } from '../src/lib/scannerBenchmark';

const result = runClientBenchmark(500);

console.log('# Browser Scanner Benchmark');
console.log(`- Fixtures Passed: ${result.passedCases} / ${result.totalCases}`);
console.log(`- Precision: ${result.precision}% (TP: ${result.tp}, FP: ${result.fp})`);
console.log(`- Recall: ${result.recall}% (FN: ${result.fn}, TN: ${result.tn})`);
console.log(`- F1 Score: ${result.f1}%`);
console.log(`- Domain & Brand Detection: ${result.domainBrandPassed ? 'PASS' : 'FAIL'}`);
console.log(
  `- Synthetic Scale: ${result.scaleFiles} files in ${result.scaleElapsedMs} ms (${result.filesPerSec} files/sec)`,
);
console.log(`- Clean-Tree False Positives: ${result.cleanTreeFalsePositives}`);

const failed = result.cases.filter((c) => !c.passed);
if (failed.length > 0) {
  console.error('\nFailed browser benchmark fixtures:');
  for (const item of failed) {
    console.error(
      `  - ${item.id} (${item.kind}): expected=${item.expectedRule ?? 'None'}, observed=${item.matchedRules.join(', ') || 'None'}`,
    );
  }
}

if (
  result.passedCases !== result.totalCases ||
  !result.domainBrandPassed ||
  result.cleanTreeFalsePositives > 0
) {
  process.exit(1);
}
