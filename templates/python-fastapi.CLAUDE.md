# CLAUDE.md — Python & FastAPI

## Quick Commands
- Format & Lint: `ruff check . && ruff format --check .`
- Typecheck: `mypy app/`
- Tests: `pytest -q`
- Run local API: `uvicorn app.main:app --reload`

## Scope & Architecture
- Stack: Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2.0 (async).
- `app/api/` — Thin HTTP routers and request/response schemas.
- `app/services/` — Business logic (no direct FastAPI `Request` coupling).
- `app/db/` — Models, sessions, and Alembic migrations.

## Do-Not-Touch Rules
- Do NOT edit historical files in `alembic/versions/` — create a new migration instead.
- Do NOT catch bare `except:` or return `200 OK` on handled failure states.
- Do NOT commit `.env`, API keys, or SQLite/dump artifacts.
- Do NOT add third-party packages to `pyproject.toml` without confirmation.

## Style & Workflow
- Type-annotate all public functions and Pydantic models explicitly.
- Write Arrange-Act-Assert tests covering happy path, invalid input, and 4xx/5xx paths.
- Run `ruff`, `mypy`, and `pytest` before marking any task complete.
