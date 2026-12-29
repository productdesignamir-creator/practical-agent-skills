---
name: sql-index-auditor
description: Audits slow PostgreSQL and SQLite/D1 SQL queries against table schemas and row counts to identify full table scans, N+1 patterns, non-sargable predicates, and optimal composite index column order. Use when optimizing slow SQL queries, designing composite indexes, or reviewing database migrations. Do not use for NoSQL document modeling or frontend state management.
license: MIT
compatibility: PostgreSQL 14+, SQLite 3 / Cloudflare D1.
metadata:
  author: practical-agent-skills
  version: "1.0.0"
---

# SQL Query & Composite Index Auditor

## Goal
Diagnose real query bottlenecks from schema + approximate row counts and output exact, minimal index and query fixes without breaking result ordering.

## Required Inputs (Ask First If Missing)
If the user omits `CREATE TABLE` definitions or approximate table row counts, ask for them before proposing indexes. Never guess column types or cardinality.

## Audit Steps
1. **Identify the Primary Bottleneck:** Classify as full table scan, non-sargable predicate (e.g., `LOWER(email) = ?` or `DATE(created_at) = ?` preventing index usage), N+1 loop query, unnecessary `SELECT *`, or redundant join.
2. **Apply Equality-Before-Range Column Order:** For composite B-tree indexes, place high-selectivity equality columns (`=`) first, followed by range/sort columns (`>`, `<`, `BETWEEN`, `ORDER BY`).
3. **Preserve Exact Semantics:** Any rewritten SQL query must return identical rows, `NULL` handling, and sort order.
4. **State Write-Amplification Tradeoffs:** Note the insert/update overhead of each proposed index and flag redundant existing indexes that can be dropped.

## Output Format
1. Root bottleneck (1–2 sentences).
2. Exact `CREATE INDEX` statement(s) with column-order rationale.
3. Rewritten SQL query (only if needed).
4. Write-amplification & verification note (`EXPLAIN QUERY PLAN` / `EXPLAIN (ANALYZE, BUFFERS)`).
