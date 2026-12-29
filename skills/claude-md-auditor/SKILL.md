---
name: claude-md-auditor
description: Audits and compresses bloated CLAUDE.md or AGENTS.md repository instruction files into concise, executable checklists under 80 lines covering Scope, Do-Not-Touch rules, Verification Commands, and Style. Use when creating, reviewing, or trimming CLAUDE.md, AGENTS.md, or .cursorrules files. Do not use for writing end-user README.md documentation or product PRDs.
license: MIT
compatibility: Works with Claude Code, Codex, Cursor, GitHub Copilot, and Antigravity.
metadata:
  author: practical-agent-skills
  version: "1.0.0"
---

# CLAUDE.md & AGENTS.md Auditor

## Goal
Turn verbose repository handbooks into short, checkable instruction files (`40–80` lines) that coding agents follow consistently on every turn.

## Audit Checklist
Inspect the target instruction file and flag every violation:
1. **Length > 80 lines:** Move architectural history, onboarding prose, and API docs into `docs/` and link to them instead.
2. **Missing Verification Commands:** Verify exact runnable commands exist for `typecheck`, `lint`, `test`, and `build` (copied from `package.json`, `pyproject.toml`, or `Makefile`).
3. **Vague Style Rules:** Replace non-verifiable lines ("write clean, maintainable code") with checkable rules ("prefer early returns; keep helpers under 40 lines; zero `any` casts").
4. **Missing Do-Not-Touch Boundaries:** Confirm protected paths (`.env*`, migrations, deployment bindings, lockfiles, public API contracts) are explicitly listed.
5. **Missing Stop Conditions:** Require a 3-bullet plan before multi-file edits (`>2` files) and explicit approval before adding new third-party dependencies.
6. **Multi-Agent Drift:** If both `CLAUDE.md` and `AGENTS.md` exist, keep `AGENTS.md` as the single source of truth and make `CLAUDE.md` a short pointer.

## Required Output Format
Return:
1. **Audit Scorecard** (`Line Count`, `Missing Sections`, `Vague Rules Found`).
2. **Trimmed Replacement File** (under 80 lines, ready to save).
3. **What Was Moved Out** (bullet list of background docs to keep in `docs/`).
