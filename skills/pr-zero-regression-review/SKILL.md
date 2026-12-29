---
name: pr-zero-regression-review
description: Performs high-signal pull request and git diff reviews focused on preventing silent production regressions: swallowed exceptions, type-safety bypasses, API/schema contract drift, SQL/XSS injection, and missing edge-case tests. Use when reviewing a git diff, PR, or release branch before merging. Do not use for brainstorming architecture or formatting-only lint passes.
license: MIT
metadata:
  author: practical-agent-skills
  version: "2.0.0"
  references: "Arrange-Act-Assert Test Matrix & Static Defect Patterns"
---

# Zero-Regression PR & Diff Reviewer

Review code diffs to catch **real runtime bugs and behavioral regressions** — never waste reviewer attention on nitpicky formatting or subjective style rewrites.

## Step 1: Fast Static Defect Scan on the Diff

Run these targeted patterns against the changed lines (`git diff main...HEAD`) before reading line-by-line:

| Defect Class | Language | Grep / Regex Pattern to Flag |
| :--- | :--- | :--- |
| **Swallowed Exception** | TS / JS | `catch\s*\([^)]*\)\s*\{\s*\}` |
| **Swallowed Exception** | Python | `except(\s+Exception)?\s*:\s*pass` |
| **Type Safety Bypass** | TypeScript | `:\s*any\b\|as\s+any\b\|@ts-ignore\|@ts-nocheck` |
| **Type Safety Bypass** | Python | `#\s*type:\s*ignore` (without error code) |
| **Unparameterized SQL** | SQL / JS / Py | `(SELECT\|INSERT\|UPDATE\|DELETE).+(\$\{\|f["']\|%\s*\()` |
| **Debug / Secret Leak** | Any | `console\.log\(.*(token\|secret\|password\|key)\|print\(.*secret` |

## Step 2: 5-Axis Regression Audit

1. **Silent Failure & Error Propagation:**
   - Every `catch` / `except` block must either log structured context + rethrow, return an explicit error state, or document *why* ignoring is safe.
   - Check async calls (`fetch`, DB queries, queue writes) for missing `await`, missing `res.ok` checks, or missing timeout/abort handling.
2. **Contract & Schema Drift:**
   - Did an API response shape, JSON field name, HTTP status code, env var, or DB column change?
   - Trace **every caller and serializer** in the repo (`grep` the renamed symbol) to confirm zero broken consumers.
3. **Edge-Case & State-Transition Safety:**
   - Check null/undefined/empty array inputs, `0` vs falsy checks (`if (!count)` breaks when `0` is valid!), timezone/UTC boundaries, and duplicate/idempotent retries (e.g., webhook double-delivery).
4. **Security & Auth Boundary Check:**
   - Verify authorization checks run **server-side** on the resource owner (`WHERE id = ? AND user_id = ?`), not just authentication (`if (user)`).
   - Confirm no raw HTML injection (`innerHTML`, `dangerouslySetInnerHTML`) with unsanitized user data.
5. **4-Bucket Test Coverage Audit (Arrange-Act-Assert):**
   For every non-trivial behavior change, verify tests cover:
   - **Happy path** (expected valid input)
   - **Boundary / Empty** (`null`, `""`, `[]`, `0`, max length)
   - **Invalid / Auth failure** (bad payload, unauthorized user, 4xx/5xx upstream)
   - **Regression test** (if fixing a bug, a test that fails *before* the fix and passes *after*)

## Worked Example (Before → After)

**Before (Silent Regression Bug):**
```ts
async function loadCredits(userId: string) {
  try {
    const res = await fetch(`/api/credits/${userId}`);
    const data = await res.json();
    return data.credits || 3; // BUG: 0 credits silently becomes 3!
  } catch (e) {}              // BUG: returns undefined silently on network error
}
```

**After (Zero-Regression Fix):**
```ts
async function loadCredits(userId: string): Promise<number> {
  const res = await fetch(`/api/credits/${userId}`);
  if (!res.ok) throw new Error(`Credits fetch failed: HTTP ${res.status}`);
  const data: { credits?: number } = await res.json();
  return data.credits ?? 0; // Nullish coalescing preserves valid 0
}
```

## Required Review Output Format

Group findings strictly by severity (skip empty sections):
- **`[BLOCKER]`** Must fix before merge (runtime crash, data loss, security hole, broken contract).
- **`[WARNING]`** Edge-case bug, missing regression test, or hidden performance cliff.
- **`[NIT]`** Optional clarity improvement (max 3 per PR; never block merge).

Each finding MUST include: `file:line`, **Why it breaks**, and a **concrete minimal fix**. End with `APPROVE` or `REQUEST CHANGES`.
