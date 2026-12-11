# AI Slop, Broken Fixes & AI Integration Audit Checklist

Use this reference during **Phase 2** of `slop-ui-ai-auditor`. Every check is
stack-agnostic: apply the equivalent construct for TypeScript/JavaScript,
Python, Go, Rust, Swift, Kotlin, or edge worker runtimes. Pair this guide with
`references/security-and-api-audit.md` for security boundaries on AI and API
routes.

---

## 1. Half-Wired & Dead Fixes (AI Slop Patterns)

Repeated AI coding turns often leave behind parallel implementations, partial
rewrites, and inert glue code. Hunt for these systematically:

### 1.1 Unreferenced & Duplicate Artifacts
- [ ] **Duplicate parallel files:** Look for pairs such as `auth.ts` +
  `authV2.ts`, `Client.tsx` + `ClientNew.tsx`, `utils_old.py`, `*.bak`, or
  multiple components implementing the same modal/card/form. Verify which file
  is actually imported by the entry graph and remove orphaned duplicates.
- [ ] **Orphaned helpers, hooks, and endpoints:** Search for exported functions,
  React hooks, API routes, or worker handlers with zero callers outside tests.
- [ ] **Dead feature flags & unreachable branches:** Check for hardcoded
  `if (false)`, `const USE_NEW_FLOW = true` with an unused legacy branch, or
  commented-out blocks left behind after a refactor.
- [ ] **Shadowed configuration files:** Look for conflicting configs (e.g. both
  `.eslintrc` and `eslint.config.js`, stale `tailwind.config.js` alongside
  Tailwind v4 `@import "tailwindcss"`, or duplicate `.env` parsers).

### 1.2 Inert & Placeholder Logic
- [ ] **No-op event handlers:** Search for `onClick={() => {}}`,
  `onChange={() => null}`, `console.log("clicked")` as the sole action, or
  backend handlers returning hardcoded `200 OK` without performing work.
- [ ] **Mock/placeholder data leaked into production paths:** Check for
  hardcoded arrays (`MOCK_USERS`, `SAMPLE_ITEMS`, `dummyResponse`), `lorem ipsum`
  strings, fake timestamps, or fallback branches that silently serve mock data
  instead of surfacing real errors.
- [ ] **Unfinished stubs in live paths:** Flag `TODO`, `FIXME`, `HACK`,
  `NotImplementedError`, `throw new Error("not implemented")`, or empty `pass`
  blocks reachable from real user interactions.
- [ ] **Phantom dependencies & unused imports:** Check manifests for packages
  installed during failed attempts that are never imported, or imports left
  unused after edits.

---

## 2. AI, LLM & External Async Boundaries

AI-powered features fail differently from deterministic CRUD code because model
outputs are probabilistic, latencies are high, and schemas drift silently.

### 2.1 Resilience: Timeouts, Retries & Fallbacks
- [ ] **Explicit timeouts on every outbound call:** Verify `fetch`, SDK calls,
  database queries, and worker subrequests configure a timeout or
  `AbortController` / context deadline. Unbounded requests hang UI states and
  exhaust serverless worker concurrency.
- [ ] **Bounded retries with backoff:** Retry only transient failures (`429`,
  `500`, `502`, `503`, `504`, network reset) with exponential backoff + jitter
  and a strict max attempt cap. Never blindly retry `400`/`401`/`403` errors.
- [ ] **Cancellation on unmount / superseding input:** For search-as-you-type,
  streaming chat, or regenerations, abort superseded requests so stale slower
  responses cannot overwrite newer UI state.
- [ ] **Graceful degradation:** Confirm the caller handles provider outages,
  rate limits, empty completions, safety blocks, or truncated streams cleanly
  without crashing the UI or corrupting persisted records.

### 2.2 Output Validation & Schema Contracts
- [ ] **Strict runtime validation of model outputs:** Never trust `JSON.parse()`
  cast as a TypeScript type (`as MyResult`) or unchecked dict access in Python.
  Validate structured AI outputs with a runtime schema (Zod, Valibot, Pydantic,
  JSON Schema) and handle parse/validation failures explicitly.
- [ ] **Caller-to-provider contract alignment:** Compare request payloads,
  response field names, streaming chunk formats, and error envelopes between
  frontend callers, backend/edge proxies, and provider SDKs.
- [ ] **Native structured output & fence hygiene:** Prefer native JSON schema /
  structured output mode over fragile regex parsing; if fenced JSON must be
  parsed, extract cleanly and recover gracefully on malformed payloads.
- [ ] **Streaming lifecycle integrity:** Verify SSE/WebSocket/ReadableStream
  readers flush partial buffers, close cleanly on abort/error, handle `[DONE]`
  or malformed chunks, and release locks in `finally`.

### 2.3 Model Configs & Cost Hygiene
- [ ] **Stale or deprecated model IDs:** Flag retired or outdated identifiers
  (e.g., `text-davinci-*`, `gpt-3.5-turbo`, `gemini-1.0-pro`, legacy
  `gemini-pro`, `claude-2*`, `claude-instant-*`) and confirm model strings match
  the installed SDK version.
- [ ] **Centralized model & budget configuration:** Keep model names, explicit
  `max_tokens`/`maxOutputTokens` caps, timeouts, and temperatures in a single
  typed config module rather than scattering magic strings across routes.

---

## 3. Root-Cause & Contract Integrity

When auditing or repairing a defect, verify the blast radius across the repo.

### 3.1 Error Handling & State Consistency
- [ ] **No silent exception swallowing:** Flag empty `catch {}`, `except: pass`,
  or catch blocks that only `console.log` and return `undefined`/`[]`, hiding
  failures from callers and users.
- [ ] **Accurate HTTP & domain status mapping:** Ensure API routes propagate
  meaningful status codes (`400` validation, `401/403` auth, `429` rate limit,
  `502/504` upstream failure) instead of returning `200` with an error string.
- [ ] **Concurrency & race conditions:** Check React effects, state reducers,
  queues, and database writes for stale closures, duplicate subscriptions,
  missing idempotency keys, or non-atomic read-modify-write updates.

### 3.2 Caller Graph & Test Integrity
- [ ] **Verify every caller after signature changes:** Search the entire repo
  for every symbol whose parameters, return type, or side effects change—
  including worker entrypoints, background jobs, CLI scripts, and test fixtures.
- [ ] **Detect weakened or tautological tests:** Flag tests that assert `true`,
  skip failing assertions (`it.skip`, `@pytest.mark.skip`), mock away the exact
  unit under test, or were never updated after a contract change.
- [ ] **Type-safety escape hatches:** Inspect new `as any`, `@ts-ignore`,
  `@ts-expect-error`, `# type: ignore`, or `unsafe` blocks introduced during
  earlier fixes; replace with proper types or runtime guards.
