---
name: pr-zero-regression-review
description: Reviews pull requests and refactoring diffs for silent regressions, broken public contracts, weakened types, swallowed exceptions, and missing edge-case tests. Use when reviewing git diffs, refactoring legacy modules, or auditing AI-generated code before merging. Do not use for greenfield architecture brainstorming or UI visual design critiques.
license: MIT
compatibility: Language-agnostic; optimized for TypeScript, Python, Go, and SQL repos.
metadata:
  author: practical-agent-skills
  version: "1.0.0"
---

# Zero-Regression PR & Diff Reviewer

## Goal
Catch the silent failure modes most commonly introduced during fast refactors and AI-assisted pull requests before code reaches `main`.

## 6 High-Signal Checks
1. **Public Contract Drift:** Verify exported function names, parameter types, return shapes, HTTP status codes, and error keys remain backwards-compatible unless explicitly marked as breaking.
2. **Swallowed Exceptions:** Flag empty `catch {}` / `except: pass` blocks or generic error messages that hide real failure causes.
3. **Weakened Types & Linter Bypasses:** Flag newly introduced `any`, `@ts-ignore`, `eslint-disable`, or `# type: ignore` added solely to silence compiler errors.
4. **Unrequested Scope Creep:** Flag formatting-only rewrites of unrelated files or newly added third-party dependencies when stdlib helpers suffice.
5. **Edge-Case Test Coverage:** Confirm tests cover four explicit buckets in Arrange-Act-Assert form: happy path, invalid inputs (`null`, empty, malformed), boundary values (`0`, negative, duplicates), and external failures (timeouts, HTTP 429/500).
6. **Secret & Config Hygiene:** Confirm zero hardcoded tokens, live credentials, or unintended environment config changes exist in the diff.

## Output Format
Group findings strictly by severity (`Blocker`, `Warning`, `Nit`) with exact `file:line` references and a minimal drop-in fix for every Blocker.
