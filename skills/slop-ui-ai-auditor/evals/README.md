# Agent Skill Evals

This directory follows the Anthropic `skill-creator` evaluation schemas so `slop-ui-ai-auditor` can be evaluated at the **agent layer** (triggering accuracy and end-to-end audit quality), complementing the deterministic scanner benchmarks in `scripts/benchmark_scanner.py`.

## Files

- `trigger-evals.json`: 20 balanced prompts (10 `should_trigger: true`, 10 `should_trigger: false`) covering all four audit domains (security/APIs, AI slop, performance/SEO, README-first UI/UX) plus tricky near-miss prompts that should not trigger the skill.
- `evals.json`: 4 end-to-end audit tasks referencing compact sample files in `fixtures/`, each with explicit pass/fail `expectations` for grading an agent's real transcript and output.
- `fixtures/`: Small, self-contained sample files used by `evals.json`. Because they live under a `fixtures/` directory, `scan_slop.py` automatically treats them as fixture paths when scanning the repository root. Pass `--include-tests` when targeting `evals/fixtures/` directly.

## Offline Validation (Zero Dependencies, Runs in CI)

Validate frontmatter compliance (`agentskills.io` spec), `.claude-plugin/marketplace.json`, licenses, and both eval JSON schemas without calling any external API:

```bash
python3 -m unittest skills/slop-ui-ai-auditor/tests/test_skill_spec.py -v
```

## Running Live Agent Evals

With the Anthropic `skill-creator` scripts (or any Claude Code / Agent Skills harness):

```bash
# 1. Trigger accuracy eval against trigger-evals.json
python3 path/to/skill-creator/scripts/run_eval.py \
  --eval-set skills/slop-ui-ai-auditor/evals/trigger-evals.json \
  --skill-path skills/slop-ui-ai-auditor \
  --num-workers 4

# 2. End-to-end audit grading using evals.json
# Run each prompt in evals.json inside an isolated workspace containing the listed files,
# then grade every statement in expectations[] against the resulting files and transcript.
```
