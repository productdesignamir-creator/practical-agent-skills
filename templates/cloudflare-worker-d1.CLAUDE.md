# CLAUDE.md — Cloudflare Workers & D1

## Quick Commands
- Local dev: `npx wrangler dev`
- Typecheck: `npm run typecheck`
- Tests: `npm test`
- Deploy staging ONLY: `npx wrangler deploy --env staging`

## Scope & Architecture
- Stack: Cloudflare Workers (ES Modules), D1 (SQLite), KV/R2 bindings.
- `src/worker.mjs` — Fetch router, auth middleware, and API handlers.
- `migrations/` — Ordered SQLite/D1 schema migrations.
- `public/` — Static frontend assets.

## Do-Not-Touch Rules
- NEVER deploy to production or alter production `wrangler.toml` bindings/secrets unless explicitly instructed.
- NEVER strip existing Worker bindings (`keep_bindings` / env vars / D1 IDs) during deploy.
- NEVER interpolate untrusted input into SQL strings — use `.bind(...)` prepared statements exclusively.
- NEVER log tokens, cookies, or secrets in responses or console output.

## Style & Workflow
- Keep Worker startup fast and zero-bloat; avoid Node-only APIs unless `nodejs_compat` is enabled.
- Verify staging endpoints return expected HTTP status codes before proposing production promotion.
- Post a 3-bullet plan before modifying auth, billing, or schema migrations.
