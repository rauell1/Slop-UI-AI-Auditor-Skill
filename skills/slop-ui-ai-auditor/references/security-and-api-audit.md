# Full-Stack Security & API Vulnerability Audit Checklist

Use this reference during **Phase 3** of `slop-ui-ai-auditor`. Trace every
untrusted entry point (HTTP/RPC routes, query strings, request bodies, headers,
cookies, file uploads, webhooks, WebSockets, AI prompts, and third-party
responses) across backend, edge worker, web, and mobile runtimes.

---

## 1. Authentication, Access Control & API Route Protection

- [ ] **Server-side auth on every protected route:** Verify every non-public
  API endpoint, server action, RPC handler, and WebSocket upgrade enforces
  authentication on the server, never rely on client-side route guards or hidden
  UI buttons alone.
- [ ] **Resource ownership & object-level authorization (IDOR):** Confirm
  endpoints reading, updating, or deleting a record by ID verify that the
  authenticated caller owns the resource or holds an explicit server-verified
  role/permission (never trust `userId` or `role` sent in the request body).
- [ ] **Secure password & session handling:** Hash passwords with strong slow
  KDFs (`argon2`, `scrypt`, or `bcrypt`) using per-user salts; never store
  plaintext passwords or reversible hashes. Keep session/JWT signing secrets
  high-entropy from server environment variables with no weak hardcoded fallback.
- [ ] **Safe token storage & cookie flags:** Avoid storing long-lived bearer
  tokens or refresh tokens in `localStorage` where XSS can exfiltrate them. When
  using session cookies, enforce `HttpOnly`, `Secure`, appropriate `SameSite`,
  and bounded expiration/rotation.
- [ ] **Webhook & callback authenticity:** Verify cryptographic signatures
  (e.g., HMAC-SHA256 with timing-safe comparison) and replay timestamps on every
  inbound payment, auth, or third-party webhook before mutating state.

---

## 2. Injection, XSS, CSRF & Input Validation

- [ ] **Strict runtime input validation:** Validate all request bodies, query
  params, path params, and headers at the API boundary using a typed schema
  (Zod, Valibot, Joi, Pydantic, Go struct validators) with explicit type, range,
  and length caps: reject unknown or oversized payloads cleanly with `400`/`413`.
- [ ] **SQL & NoSQL injection prevention:** Use parameterized queries, prepared
  statements, or safe ORM query builders exclusively. Never concatenate or
  interpolate untrusted strings into SQL, and strip/validate object keys to
  prevent NoSQL operator injection (e.g., `{"$ne": null}`).
- [ ] **Command & code injection prevention:** Never pass untrusted input to
  `eval`, `new Function`, `exec`, `execSync`, `os.system`, or subprocess calls
  with `shell=True`. When invoking external binaries, use argument arrays with
  strict allowlists.
- [ ] **Path traversal & upload confinement:** Normalize user-influenced file
  paths (`path.resolve`) and verify the resolved path starts with the intended
  base directory plus a path separator. Validate uploaded file MIME types,
  enforce size limits, generate random storage names, and never serve untrusted
  uploads as executable HTML/JS on the app origin.
- [ ] **Server-Side Request Forgery (SSRF) protection:** When backend or worker
  routes fetch user-supplied URLs (link previews, webhooks, proxies), restrict
  protocols to `http:`/`https:`, enforce a host allowlist where possible, and
  block loopback, private RFC1918, and cloud metadata IPs (`127.0.0.1`,
  `localhost`, `169.254.169.254`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- [ ] **Cross-Site Scripting (XSS) & unsafe URL schemes:** Avoid
  `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, and
  `document.write` on untrusted or AI-generated content; sanitize strictly if
  rich HTML is required. Validate dynamic `href`/`src` URLs to block
  `javascript:` and unsafe `data:` schemes.
- [ ] **CSRF & cross-origin mutation protection:** For cookie-authenticated
  `POST`/`PUT`/`PATCH`/`DELETE` routes, enforce CSRF tokens or verify `Origin` /
  `Referer` against the trusted host (or require a non-simple custom header with
  strict CORS).

---

## 3. Secrets, CORS, Security Headers & Rate Limiting

- [ ] **Strict server-only secret boundaries:** Keep database URLs, LLM API
  keys, Stripe/payment secrets, OAuth client secrets, and signing keys strictly
  in server-side environment variables (`process.env`, platform secret bindings)
  and document only empty placeholders in `.env.example`. Never expose private
  secrets via `VITE_`, `NEXT_PUBLIC_`, `PUBLIC_`, or committed literals, and
  never log secrets or `Authorization` headers.
- [ ] **Explicit CORS allowlists:** Never combine wildcard
  `Access-Control-Allow-Origin: *` (or blind `Origin` reflection) with
  authenticated routes or `Access-Control-Allow-Credentials: true`. Restrict
  allowed origins, methods, and headers explicitly.
- [ ] **Hardened HTTP security headers:** Configure `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: strict-origin-when-cross-origin`, HSTS (`Strict-Transport-Security`)
  in production HTTPS environments, and a tailored `Content-Security-Policy`
  (plus frame protection appropriate to whether the app is embedded).
- [ ] **Rate limiting & payload size caps:** Enforce request body size limits
  (e.g., `100kb to 1mb` default) and per-IP/per-user rate limits on login,
  signup, password reset, search, file upload, and AI generation endpoints to
  prevent brute-force and denial-of-wallet abuse.
- [ ] **Safe error responses:** Return structured, non-leaky error envelopes to
  clients (`400`, `401`, `403`, `404`, `429`, `500`) without exposing raw SQL
  errors, stack traces, internal file paths, or upstream provider keys.

---

## 4. AI Prompt Injection, Output Safety & Cost Caps

- [ ] **Prompt & instruction separation:** Clearly delimit untrusted user text
  and retrieved RAG/web documents from system instructions; never let untrusted
  content override system policies or inject raw tool parameters unchecked.
- [ ] **Output & tool-call validation:** Treat all model output as untrusted
  input. Validate structured outputs against a runtime schema, sanitize rendered
  Markdown/HTML, and require server-side authorization plus parameter validation
  (and user confirmation for destructive actions) before executing AI tool calls.
- [ ] **Token, latency & cost guardrails:** Enforce explicit input character
  limits, `max_tokens` / `maxOutputTokens` ceilings, request timeouts, and
  per-user quotas or rate limits on every AI route so runaway loops or abusive
  prompts cannot exhaust budgets.

---

## 5. Dependencies, Supply Chain & Deployment Configs

- [ ] **Dependency vulnerability audit:** Run the repository's native lockfile
  audit (`bun audit`, `npm audit`, `pnpm audit`, `pip-audit`, `cargo audit`,
  `govulncheck`) and upgrade flagged direct dependencies cleanly rather than
  blindly running destructive `--force` fixes.
- [ ] **Lockfile & install hygiene:** Verify a deterministic lockfile is
  committed, unused phantom dependencies are pruned, and CI installs with frozen
  lockfiles without executing untrusted post-install scripts unnecessarily.
- [ ] **Production deployment & runtime posture:** Confirm debug flags
  (`DEBUG=true`, verbose ORM query logging, Swagger/GraphQL introspection on
  private APIs) are disabled in production, reverse-proxy trust (`trust proxy`)
  matches deployment topology, containers run as non-root users, and `.env` /
  private keys are excluded via `.gitignore` and `.dockerignore`.
