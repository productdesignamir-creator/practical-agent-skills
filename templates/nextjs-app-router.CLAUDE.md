# CLAUDE.md — Next.js App Router

## Quick Commands
- Dev server: `npm run dev`
- Typecheck: `npx tsc --noEmit`
- Lint: `npm run lint`
- Tests: `npm test`
- Build: `npm run build`

## Scope & Architecture
- Stack: Next.js (App Router), TypeScript strict, Tailwind CSS.
- `app/` — Route segments, layouts, and Server Actions.
- `components/` — Shared UI; default to Server Components, add `"use client"` only for interactive leaves.
- `lib/` — Pure domain logic, validation schemas, and database helpers.

## Do-Not-Touch Rules
- Do NOT move secrets or server-only DB calls into `"use client"` modules.
- Do NOT modify `next.config.*`, `middleware.ts`, or database migrations without asking.
- Do NOT disable ESLint rules or weaken TypeScript types (`any`, `as unknown as`).
- Do NOT skip input validation on Server Actions or Route Handlers.

## Style & Workflow
- Keep diffs minimal and scoped to the active ticket.
- Post a 3-bullet plan before multi-file refactors or schema changes.
- Verify `tsc --noEmit`, `lint`, and `build` pass before concluding.
