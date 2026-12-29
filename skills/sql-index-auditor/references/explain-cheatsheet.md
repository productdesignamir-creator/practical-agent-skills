# PostgreSQL & SQLite Query Planner Cheat Sheet

Quick reference for reading `EXPLAIN` output and verifying index effectiveness.

## PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)` Signals

| Plan Signal | Meaning | Action |
| :--- | :--- | :--- |
| `Seq Scan` on large table | Full table scan; no usable index or non-sargable predicate | Rewrite predicate to be sargable or add composite/partial B-tree index |
| `Index Scan` + high `Rows Removed by Filter` | Index matched a broad prefix, then discarded many rows from heap | Add the filtered equality column to the index key |
| `Index Only Scan` + high `Heap Fetches` | Visibility map is stale; Postgres still hitting table heap | Run `VACUUM <table>;` / tune autovacuum scale factor |
| `Sort Method: external merge Disk` | `ORDER BY` spilled to disk | Align index trailing column with `ORDER BY` direction (`DESC`) |
| `Buffers: shared read=...` (high) | Disk I/O cache misses | Reduce scanned pages via partial or covering `INCLUDE` index |

### PostgreSQL Covering + Partial Pattern
```sql
CREATE INDEX CONCURRENTLY idx_invoices_org_open
ON invoices (org_id, due_date ASC)
INCLUDE (total_cents, currency)
WHERE status = 'open';
```

## SQLite / Cloudflare D1 `EXPLAIN QUERY PLAN` Signals

| Plan Signal | Meaning | Action |
| :--- | :--- | :--- |
| `SCAN <table>` | Full table scan | Add index matching `WHERE` / `JOIN` columns |
| `SEARCH <table> USING INDEX ...` | Index lookup + table row fetch | Good; add remaining `SELECT` columns if hot path needs covering index |
| `SEARCH <table> USING COVERING INDEX ...` | Zero table lookups (optimal) | Done — verify write overhead is acceptable |
| `USE TEMP B-TREE FOR ORDER BY` | In-memory/temp sort required | Append `ORDER BY` column(s) to index after equality columns |

### SQLite Selectivity Maintenance
```sql
ANALYZE;          -- Populates sqlite_stat1 with real cardinality estimates
PRAGMA optimize;  -- Recommended periodically before closing long-lived connections
```
