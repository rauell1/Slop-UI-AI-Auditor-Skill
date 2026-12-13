# Accuracy on outside test suites

The fixture benchmarks in this repository score 100 percent, but the same people wrote the fixtures and the rules, so that only shows the rules match their own examples. This page measures the scanner on labeled test suites it was never tuned on, and compares it with two well known free tools on the same cases.

## Method

- **Suites.** The OWASP Benchmark for Python (v0.1, 1,230 test cases, commit f129148) and for Java (v1.2, 2,740 test cases, commit 1357c9b). Each test case is one small web handler, labeled with a vulnerability category, its CWE, and whether it is a real vulnerability or a safe lookalike.
- **Scoring.** A test case counts as flagged when a tool reports a finding in that test case's file with the same CWE. `tests/accuracy/suites.json` maps this scanner's rule ids and Bandit's test ids to CWEs; Semgrep findings carry their own CWE metadata.
- **Score.** For each category: true positive rate minus false positive rate, the OWASP Benchmark score. 0 is no better than guessing (or flagging everything), 100 is perfect.
- **Coverage.** Categories a tool has no rule for are listed as not covered and left out of its average, so a tool is not punished for scope it never claimed. Read the average together with the coverage.
- **Tools compared.** This scanner (v1.2.0 plus the fixes on this branch), Bandit 1.9.4 with default settings, and Semgrep 1.189.0 with the free community rules from semgrep/semgrep-rules at commit 8eb1ac1 (the `python` and `java` folders). Semgrep's paid rules and cross-file analysis were not used.
- **Measured on** 2026-12-13.

Reproduce with:

```bash
python3 scripts/accuracy.py --bandit --semgrep-rules /path/to/semgrep-rules
```

## Summary

| Suite | Tool | Categories covered | Average score | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| Python | slop-ui-ai-auditor | 7 of 14 | 24.2 | 50.6 % | 51.5 % |
| Python | Bandit | 5 of 14 | 4.1 | 44.2 % | 57.5 % |
| Python | Semgrep community | 8 of 14 | 17.9 | 49.3 % | 40.1 % |
| Java | slop-ui-ai-auditor | 4 of 11 | 3.9 | 63.1 % | 14.3 % |
| Java | Semgrep community | 10 of 11 | 38.4 | 66.9 % | 87.0 % |

## What this says

- **Python is competitive with the free tools, but far from good.** An average of 24 means the scanner is only somewhat better than guessing in the categories it covers. It does well on SQL injection (5 of 5, no false alarms) and deserialization, and is weak on path traversal and cross-site scripting.
- **Command and code injection rules flag every call.** `ast-py-subprocess-shell` and `ast-py-unsafe-eval-exec` fire on any `shell=True` or `eval()`, whether or not request input reaches them, so they score 0 or below, exactly like Bandit. They are reminders to look, not evidence of a vulnerability.
- **Python cross-site scripting scores 0.** The suite's handlers return an HTML string built from request input straight from the view, which the scanner does not treat as a sink yet. The safe cases escape with a helper; telling the two apart is the next improvement.
- **Java is weak.** The Java support follows input only inside one function, and the Benchmark's Java cases pass input through helper classes and collections, so recall is 14 percent. Semgrep's community rules find far more, at the cost of many false alarms (73 percent false positive rate on SQL injection).
- **Two real gaps were fixed because of this run.** `codecs.open`, `io.open` and `pathlib.Path` were not treated as file access, and `flask.redirect(...)` written with the module name was missed. Fixing them raised the Python average from 17.7 to 24.2 without any rule written for the suite itself.
- **Not measured here.** The AI slop, UI and SEO rules, which are this tool's main purpose, have no outside labeled suite. These numbers only cover the security rules.

The scanner's counts are pinned in `tests/accuracy/expected.json`, and the `accuracy` CI job fails when they change, so a pull request that lowers them has to say why.

## Full results

### owasp-benchmark-python (1230 test cases, commit f129148)

#### Python: slop-ui-ai-auditor

| Category | CWE | Real | TP | FN | FP | TN | TPR % | FPR % | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cmdi | 78 | 13 | 7 | 6 | 7 | 0 | 53.8 | 100.0 | -46.2 |
| codeinj | 94 | 20 | 20 | 0 | 33 | 0 | 100.0 | 100.0 | 0.0 |
| deserialization | 502 | 18 | 18 | 0 | 12 | 24 | 100.0 | 33.3 | 66.7 |
| hash | 328 | 71 | | | | | | | not covered |
| ldapi | 90 | 16 | | | | | | | not covered |
| pathtraver | 22 | 65 | 26 | 39 | 23 | 80 | 40.0 | 22.3 | 17.7 |
| redirect | 601 | 13 | 9 | 4 | 8 | 13 | 69.2 | 38.1 | 31.1 |
| securecookie | 614 | 24 | | | | | | | not covered |
| sqli | 89 | 5 | 5 | 0 | 0 | 11 | 100.0 | 0.0 | 100.0 |
| trustbound | 501 | 18 | | | | | | | not covered |
| weakrand | 330 | 99 | | | | | | | not covered |
| xpathi | 643 | 51 | | | | | | | not covered |
| xss | 79 | 31 | 0 | 31 | 0 | 58 | 0.0 | 0.0 | 0.0 |
| xxe | 611 | 8 | | | | | | | not covered |

Covered categories: average score 24.2, precision 50.6 %, recall 51.5 % (TP 85, FP 83, FN 80, TN 186)

#### Python: bandit

| Category | CWE | Real | TP | FN | FP | TN | TPR % | FPR % | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cmdi | 78 | 13 | 7 | 6 | 7 | 0 | 53.8 | 100.0 | -46.2 |
| codeinj | 94 | 20 | 20 | 0 | 33 | 0 | 100.0 | 100.0 | 0.0 |
| deserialization | 502 | 18 | 18 | 0 | 12 | 24 | 100.0 | 33.3 | 66.7 |
| hash | 328 | 71 | | | | | | | not covered |
| ldapi | 90 | 16 | | | | | | | not covered |
| pathtraver | 22 | 65 | | | | | | | not covered |
| redirect | 601 | 13 | | | | | | | not covered |
| securecookie | 614 | 24 | | | | | | | not covered |
| sqli | 89 | 5 | 5 | 0 | 11 | 0 | 100.0 | 100.0 | 0.0 |
| trustbound | 501 | 18 | | | | | | | not covered |
| weakrand | 330 | 99 | | | | | | | not covered |
| xpathi | 643 | 51 | | | | | | | not covered |
| xss | 79 | 31 | 0 | 31 | 0 | 58 | 0.0 | 0.0 | 0.0 |
| xxe | 611 | 8 | | | | | | | not covered |

Covered categories: average score 4.1, precision 44.2 %, recall 57.5 % (TP 50, FP 63, FN 37, TN 82)

#### Python: semgrep

| Category | CWE | Real | TP | FN | FP | TN | TPR % | FPR % | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cmdi | 78 | 13 | 13 | 0 | 7 | 0 | 100.0 | 100.0 | 0.0 |
| codeinj | 94 | 20 | | | | | | | not covered |
| deserialization | 502 | 18 | 18 | 0 | 12 | 24 | 100.0 | 33.3 | 66.7 |
| hash | 328 | 71 | | | | | | | not covered |
| ldapi | 90 | 16 | | | | | | | not covered |
| pathtraver | 22 | 65 | 2 | 63 | 2 | 101 | 3.1 | 1.9 | 1.1 |
| redirect | 601 | 13 | 1 | 12 | 1 | 20 | 7.7 | 4.8 | 2.9 |
| securecookie | 614 | 24 | 24 | 0 | 15 | 0 | 100.0 | 100.0 | 0.0 |
| sqli | 89 | 5 | 5 | 0 | 0 | 11 | 100.0 | 0.0 | 100.0 |
| trustbound | 501 | 18 | | | | | | | not covered |
| weakrand | 330 | 99 | | | | | | | not covered |
| xpathi | 643 | 51 | | | | | | | not covered |
| xss | 79 | 31 | 0 | 31 | 16 | 42 | 0.0 | 27.6 | -27.6 |
| xxe | 611 | 8 | 8 | 0 | 20 | 0 | 100.0 | 100.0 | 0.0 |

Covered categories: average score 17.9, precision 49.3 %, recall 40.1 % (TP 71, FP 73, FN 106, TN 198)

### owasp-benchmark-java (2740 test cases, commit 1357c9b)

#### Java: slop-ui-ai-auditor

| Category | CWE | Real | TP | FN | FP | TN | TPR % | FPR % | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cmdi | 78 | 126 | 4 | 122 | 0 | 125 | 3.2 | 0.0 | 3.2 |
| crypto | 327 | 130 | | | | | | | not covered |
| hash | 328 | 129 | | | | | | | not covered |
| ldapi | 90 | 27 | | | | | | | not covered |
| pathtraver | 22 | 133 | 2 | 131 | 2 | 133 | 1.5 | 1.5 | 0.0 |
| securecookie | 614 | 36 | | | | | | | not covered |
| sqli | 89 | 272 | 52 | 220 | 36 | 196 | 19.1 | 15.5 | 3.6 |
| trustbound | 501 | 83 | | | | | | | not covered |
| weakrand | 330 | 218 | | | | | | | not covered |
| xpathi | 643 | 15 | | | | | | | not covered |
| xss | 79 | 246 | 53 | 193 | 27 | 182 | 21.5 | 12.9 | 8.6 |

Covered categories: average score 3.9, precision 63.1 %, recall 14.3 % (TP 111, FP 65, FN 666, TN 636)

#### Java: semgrep

| Category | CWE | Real | TP | FN | FP | TN | TPR % | FPR % | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cmdi | 78 | 126 | 117 | 9 | 109 | 16 | 92.9 | 87.2 | 5.7 |
| crypto | 327 | 130 | | | | | | | not covered |
| hash | 328 | 129 | 89 | 40 | 0 | 107 | 69.0 | 0.0 | 69.0 |
| ldapi | 90 | 27 | 26 | 1 | 28 | 4 | 96.3 | 87.5 | 8.8 |
| pathtraver | 22 | 133 | 120 | 13 | 106 | 29 | 90.2 | 78.5 | 11.7 |
| securecookie | 614 | 36 | 36 | 0 | 0 | 31 | 100.0 | 0.0 | 100.0 |
| sqli | 89 | 272 | 253 | 19 | 170 | 62 | 93.0 | 73.3 | 19.7 |
| trustbound | 501 | 83 | 43 | 40 | 18 | 25 | 51.8 | 41.9 | 9.9 |
| weakrand | 330 | 218 | 218 | 0 | 0 | 275 | 100.0 | 0.0 | 100.0 |
| xpathi | 643 | 15 | 14 | 1 | 13 | 7 | 93.3 | 65.0 | 28.3 |
| xss | 79 | 246 | 202 | 44 | 108 | 101 | 82.1 | 51.7 | 30.4 |

Covered categories: average score 38.4, precision 66.9 %, recall 87.0 % (TP 1118, FP 552, FN 167, TN 657)
