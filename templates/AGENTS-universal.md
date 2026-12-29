# AGENTS.md — Universal Single Source of Truth

> Multi-agent teams: keep this file as the single source of truth and add a 2-line pointer in `CLAUDE.md`:
> `Read and follow AGENTS.md at the repository root before making any changes.`

## Quick Commands
- Typecheck: `<replace with exact command>`
- Lint: `<replace with exact command>`
- Tests: `<replace with exact command>`
- Build: `<replace with exact command>`

## Scope & Entry Points
- Primary source: `src/`
- Tests: `tests/`
- Docs: `docs/`

## Do-Not-Touch Rules
- Do NOT edit `.env*`, production credentials, deployment bindings, or past DB migrations without asking.
- Do NOT weaken types (`any`, `@ts-ignore`) or add silent `catch {}` blocks.
- Do NOT install new third-party dependencies without approval.

## Stop Conditions & Verification
- Pause and ask before editing more than 2 files or changing public API contracts.
- Never report tests as passing unless you executed the exact commands above and observed exit code `0`.
