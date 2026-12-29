---
name: sql-index-auditor
description: Audits slow PostgreSQL, SQLite, and Cloudflare D1 queries using official query planner diagnostics (EXPLAIN ANALYZE BUFFERS, EXPLAIN QUERY PLAN), sargability rules, B-tree left-prefix ordering, covering INCLUDE indexes, partial indexes, and sqlite_stat1 selectivity. Use when optimizing slow SQL queries or designing schema indexes. Do not use for NoSQL document databases or general ORM scaffolding.
license: MIT
metadata:
  author: practical-agent-skills
  version: "2.0.0"
  references: "PostgreSQL Official Planner & Index Docs, SQLite Query Planner & ANALYZE Docs"
---

# SQL Query & Index Auditor (PostgreSQL / SQLite / D1)

Diagnose slow queries using real query-planner evidence rather than guesswork, and propose minimal, high-impact indexes without causing write amplification.

## Step 1: Collect Real Planner Evidence First

Never guess an index without inspecting the execution plan (see [references/explain-cheatsheet.md](references/explain-cheatsheet.md) for plan interpretation):
- **PostgreSQL:**
  ```sql
  EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) <query>;
  ```
  *(Use `TIMING OFF` when measuring pure I/O & buffer hits without per-node clock overhead.)*
- **SQLite / Cloudflare D1:**
  ```sql
  EXPLAIN QUERY PLAN <query>;
  ```
  Verify whether `sqlite_stat1` exists (`SELECT * FROM sqlite_stat1 LIMIT 20;`). Without running `ANALYZE;` or `PRAGMA optimize;`, SQLite's planner guesses selectivity!

## Step 2: 5-Point Diagnostic Checklist

1. **Sargability Check (Fix the Query Before Adding Indexes):**
   - A predicate is **non-sargable** whenever a column is wrapped in a function, cast, or arithmetic expression — blocking standard B-tree index usage.
   - **Bad:** `WHERE DATE(created_at) = '2026-12-01'` or `WHERE LOWER(email) = 'a@b.com'`
   - **Good:** `WHERE created_at >= '2026-12-01' AND created_at < '2026-12-02'` (range sargable) or create an explicit expression index `ON users (LOWER(email))`.
   - **Bad:** `WHERE name LIKE '%foo%'` (leading wildcard disables B-tree) → Use PostgreSQL `pg_trgm` GIN index or SQLite `FTS5`.
2. **Composite B-Tree Column Ordering (Equality → Sort → Range):**
   - B-tree indexes obey the **leftmost prefix rule** (PostgreSQL supports up to 32 columns).
   - Place high-selectivity **equality (`=`, `IN`)** columns first, then `ORDER BY` columns (if no preceding range), then **range (`>`, `<`, `BETWEEN`)** columns last.
   - Example for `WHERE tenant_id = ? AND status = 'active' ORDER BY created_at DESC LIMIT 20`:
     `CREATE INDEX idx_orders_tenant_status_created ON orders (tenant_id, status, created_at DESC);`
3. **Covering Indexes (`INCLUDE` in PostgreSQL / Leaf Columns in SQLite):**
   - **PostgreSQL:** Attach non-key payload columns via `INCLUDE (amount, currency)` so the planner executes an **`Index Only Scan`** without bloating internal B-tree branch pages.
   - **Visibility Map Check:** If PostgreSQL shows `Index Only Scan` with high **`Heap Fetches`**, the visibility map is stale — run `VACUUM <table>;` instead of adding another index.
   - **SQLite / D1:** Look for `USING COVERING INDEX` in `EXPLAIN QUERY PLAN`.
4. **Partial Indexes for Skewed / Hot Subsets:**
   - If 98% of rows are `status = 'completed'` and queries only scan `status = 'pending'`, use a partial index:
     `CREATE INDEX idx_jobs_pending ON jobs (created_at) WHERE status = 'pending';`
   - Shrinks index RAM footprint dramatically and eliminates index maintenance cost on completed rows. *(In SQLite, the query's `WHERE` clause must logically imply the index's `WHERE` predicate.)*
5. **Write-Amplification & Redundancy Check:**
   - Never add a new index `(tenant_id)` if `(tenant_id, created_at)` already exists — the composite index already serves leftmost-prefix lookups on `tenant_id`.
   - In PostgreSQL, always use `CREATE INDEX CONCURRENTLY` in production so writes are not blocked.

## Required Output Format

1. **Bottleneck Diagnosis:** Cite the exact plan node (`Seq Scan`, `SCAN`, high `shared read`, `Heap Fetches`, or non-sargable predicate).
2. **Query Rewrite (if applicable):** Sargable SQL rewrite before touching schema.
3. **Exact DDL Migration:** Dialect-correct `CREATE INDEX` statement (`CONCURRENTLY` for PostgreSQL) + any redundant index safe to `DROP`.
4. **Verification Command:** Exact `EXPLAIN` command + expected post-change plan node (`Index Only Scan` / `USING COVERING INDEX`).
