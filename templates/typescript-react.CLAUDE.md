# CLAUDE.md — TypeScript & React

## Quick Commands
- Typecheck: `npm run typecheck`
- Lint: `npm run lint`
- Unit tests: `npm test -- --run`
- Production build: `npm run build`

## Scope & Architecture
- Stack: TypeScript (strict), React 19, Vite.
- `src/components/` — Reusable UI primitives (stateless where possible).
- `src/features/` — Domain workflows, hooks, and API clients.
- `src/styles/tokens.css` — Semantic CSS variables (dark + light).

## Do-Not-Touch Rules
- Do NOT edit `.env*`, lockfiles, or CI workflows without explicit approval.
- Do NOT introduce `any`, `@ts-ignore`, or empty `catch {}` blocks.
- Do NOT add new npm packages when standard browser/TS APIs suffice.
- Do NOT hardcode raw hex colors outside `src/styles/tokens.css`.

## Style & Workflow
- Before touching `>2` files, post a 3-bullet plan listing target files and why.
- Prefer small functions with early returns; leave unrelated files untouched.
- Run `typecheck`, `lint`, and `test` before reporting done. Never claim a pass without executing commands.
