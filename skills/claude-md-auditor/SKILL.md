---
name: claude-md-auditor
description: Audits and refactors bloated CLAUDE.md, AGENTS.md, or .claude/rules/ files using Anthropic's official Claude Code memory hierarchy, progressive disclosure, and Hook-vs-Rule enforcement principles. Use when trimming instruction files over 80 lines, separating advisory prose from deterministic PreToolUse/Stop hooks, or fixing ignored agent rules. Do not use for writing end-user READMEs, API documentation, or application business logic.
license: MIT
metadata:
  author: practical-agent-skills
  version: "2.0.0"
  references: "Anthropic Claude Code Memory & Hooks Docs"
---

# CLAUDE.md & AGENTS.md Auditor

Refactor bloated, ignored agent instructions into a lean, high-compliance loading policy grounded in Anthropic's official Claude Code memory architecture.

## Core Principles (Official Architecture)

1. **Three-Tier Memory Hierarchy:**
   - **User (`~/.claude/CLAUDE.md`)**: Personal tone/preferences only. Never store project rules here.
   - **Project (`./CLAUDE.md` or `./.claude/CLAUDE.md`)**: Team-shared, version-controlled, loaded on every session launch. Target **40–80 lines** (hard ceiling: **<200 lines**).
   - **Directory (`subdir/CLAUDE.md`)**: Loaded on-demand only when the agent enters that directory.
2. **The `@import` Token Trap:**
   - Using `@path/to/file.md` in `CLAUDE.md` organizes text cleanly, **but does NOT save context tokens** — imported files are still loaded in full at session start.
   - To scope rules without bloating every turn, move path-specific conventions into **`.claude/rules/<topic>.md`** with `paths:` frontmatter, or directory-level `CLAUDE.md` files.
3. **Advisory Rules vs. Deterministic Hooks:**
   - `CLAUDE.md` is *advisory context*; long lists of prose rules degrade instruction adherence.
   - Anything that **must never fail** (blocking edits to `.env`/migrations, enforcing `eslint`/`ruff` after edits, running tests before finishing) MUST be moved to **Claude Code Hooks** (`PreToolUse`, `PostToolUse`, `Stop`). See [references/hooks-vs-rules.md](references/hooks-vs-rules.md) for copy-paste `.claude/settings.json` hook templates.

## Audit Workflow

1. **Measure baseline:** Run `wc -l CLAUDE.md AGENTS.md .claude/rules/*.md 2>/dev/null` and flag any root file `>80` lines (warning) or `>200` lines (blocker).
2. **Classify every instruction into 4 buckets:**
   - **KEEP in root `CLAUDE.md`:** Exact build/test/lint/typecheck commands, non-obvious legacy traps, implicit helper conventions, and any mistake you had to correct the agent on **twice**.
   - **MOVE to `.claude/rules/` or `subdir/CLAUDE.md`:** Framework/folder-specific conventions (e.g., SQL migration rules, React styling rules) that don't apply to every task.
   - **PROMOTE to Hooks (`.claude/settings.json`):** Zero-exception guardrails (forbidden files, mandatory formatter/linter, pre-commit test gate).
   - **DELETE:** Generic platitudes (*"write clean code"*, *"follow best practices"*), restatements of defaults already enforced by linters (`prettier`, `eslint`, `ruff`), or outdated architecture essays.
3. **Verify zero-drift commands:** Check `package.json`, `pyproject.toml`, or `Makefile` to confirm every command in `Quick Commands` actually exists.
4. **Prevent multi-agent duplication:** If both `AGENTS.md` and `CLAUDE.md` exist, keep the single source of truth in `AGENTS.md` and replace `CLAUDE.md` with a 2-line pointer (`@AGENTS.md`).

## Worked Example (Before → After)

**Before (Ignored Advisory Prose):**
```markdown
Please always write clean, well-typed TypeScript code and remember to run
tests before you finish. Also never edit the production database migrations
folder because it can break deployments.
```

**After (Executable Root Rule + Deterministic Hook):**
```markdown
## Quick Commands
- Typecheck & test: `npm run typecheck && npm test -- --run` (must exit 0 before reporting done)

## Do-Not-Touch
- `db/migrations/applied/*` — enforced via `PreToolUse` hook in `.claude/settings.json`
```

## Required Output Format

Return your audit in this exact structure:
1. **Baseline Metrics:** File line count, estimated token load, and `@import` expansion warnings.
2. **Triage Table:** Columns `Original Rule | Action (KEEP / MOVE / HOOK / DELETE) | Concrete Reason`.
3. **Refactored `CLAUDE.md`:** Complete drop-in file (`<=80` lines).
4. **Recommended Hook Snippet:** Exact JSON for `.claude/settings.json` if any zero-exception rule was promoted.
