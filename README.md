<p align="center">
  <img src="assets/banner.png" alt="practical-agent-skills: SKILL.md workflows, short CLAUDE.md templates, and CLI security validator" width="100%">
</p>

<p align="center">
  <a href="https://github.com/productdesignamir-creator/practical-agent-skills/actions/workflows/validate.yml"><img src="https://github.com/productdesignamir-creator/practical-agent-skills/actions/workflows/validate.yml/badge.svg" alt="Validate Skills & Templates"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-06b6d4.svg" alt="MIT License"></a>
  <a href="https://agentskills.io"><img src="https://img.shields.io/badge/Spec-agentskills.io-2563eb.svg" alt="agentskills.io Spec"></a>
</p>

# practical-agent-skills

**Stop your coding agent from ignoring your rules.**

`practical-agent-skills` is a curated set of 7 `SKILL.md` workflows, 5 short `CLAUDE.md` / `AGENTS.md` starter templates, and pure-Python security scanners for **Claude Code**, **Cursor**, **Codex**, **GitHub Copilot**, and **Antigravity**.

Most agent instruction files fail for one simple reason: they turn into 400-line wikis that models skim past. Every skill in this repo stays short, includes clear *"do not use for"* boundaries so it never fires at the wrong time, and ships with real verification scripts instead of vague advice.

---

<p align="center">
  <img src="assets/workflow-diagram.png" alt="Skill loading and security validation workflow" width="100%">
</p>

---

## Install in 30 Seconds

Clone the repo and copy only the skills you want into your agent's folder:

```bash
git clone https://github.com/productdesignamir-creator/practical-agent-skills.git

# Claude Code
cp -r practical-agent-skills/skills/* .claude/skills/

# Codex, Antigravity, or cross-agent repos
cp -r practical-agent-skills/skills/* .agents/skills/

# GitHub Copilot
cp -r practical-agent-skills/skills/* .github/skills/
```

Need a clean `CLAUDE.md` or `AGENTS.md` for a new project? Copy one template to your repo root:

```bash
cp practical-agent-skills/templates/typescript-react.CLAUDE.md ./CLAUDE.md
```

---

## 7 Skills Built for Daily Engineering Work

Each skill follows the [agentskills.io](https://agentskills.io) spec, cites official docs or published research, and keeps deep reference tables in separate `references/` or `scripts/` files so you don't burn context tokens on every turn.

| Skill | What It Fixes | Included Tools & References | Open |
| :--- | :--- | :--- | :--- |
| **`claude-md-auditor`** | Cuts bloated `CLAUDE.md` files down to `<80` lines and moves strict guardrails into Claude Code Hooks (`PreToolUse`, `PostToolUse`, `Stop`). | [hooks-vs-rules.md](skills/claude-md-auditor/references/hooks-vs-rules.md) | [SKILL.md](skills/claude-md-auditor/SKILL.md) |
| **`skill-security-auditor`** | Multi-language scanner (`Markdown`, `Python AST`, `JS/TS`, `Shell/PS1`) for OWASP LLM Top 10 (2025): decodes Unicode Tag Smuggling, Base64/Hex payloads, hidden HTML comments, homoglyph URLs, and outputs SARIF 2.1.0. | [owasp-attack-vectors.md](skills/skill-security-auditor/references/owasp-attack-vectors.md) · [scan_skill.py](skills/skill-security-auditor/scripts/scan_skill.py) | [SKILL.md](skills/skill-security-auditor/SKILL.md) |
| **`mcp-config-auditor`** | Auto-discovers MCP configs across Claude, Cursor, Windsurf, VS Code (JSONC) & Copilot (`--discover`), audits `tools/list` manifests for OWASP MCP03 Tool Poisoning & Shadowing, redacts secrets (`--fix-preview`), and pins SHA-256 hashes against rug pulls. | [mcp-hardening-checklist.md](skills/mcp-config-auditor/references/mcp-hardening-checklist.md) · [audit_mcp_config.py](skills/mcp-config-auditor/scripts/audit_mcp_config.py) | [SKILL.md](skills/mcp-config-auditor/SKILL.md) |
| **`llm-judge-no-length-bias`** | Fixes verbosity and position bias in LLM evals using atomic claim checks (FActScore), A/B order swapping, and Cohen's κ ≥ 0.70 calibration. | [cohen_kappa.py](skills/llm-judge-no-length-bias/scripts/cohen_kappa.py) | [SKILL.md](skills/llm-judge-no-length-bias/SKILL.md) |
| **`sql-index-auditor`** | Turns `EXPLAIN (ANALYZE, BUFFERS)` and SQLite/D1 `EXPLAIN QUERY PLAN` output into sargable rewrites, `INCLUDE` covering indexes, and partial indexes. | [explain-cheatsheet.md](skills/sql-index-auditor/references/explain-cheatsheet.md) | [SKILL.md](skills/sql-index-auditor/SKILL.md) |
| **`design-tokens-ui-guard`** | Catches hardcoded hex colors, WCAG 2.2 AA contrast/focus/target-size issues, and broken RTL layouts via CSS Logical Properties. | [wcag22-logical-css.md](skills/design-tokens-ui-guard/references/wcag22-logical-css.md) | [SKILL.md](skills/design-tokens-ui-guard/SKILL.md) |
| **`pr-zero-regression-review`** | Spots swallowed exceptions, `any` leaks, schema/API contract drift, and missing edge-case tests before you merge. | Worked diff examples | [SKILL.md](skills/pr-zero-regression-review/SKILL.md) |

---

## 5 Short `CLAUDE.md` & `AGENTS.md` Templates (`<65` Lines)

| Stack | What's Enforced | File |
| :--- | :--- | :--- |
| **TypeScript + React** | Strict types, semantic CSS tokens, 3-bullet plan before editing `>2` files | [typescript-react.CLAUDE.md](templates/typescript-react.CLAUDE.md) |
| **Next.js App Router** | Server vs `"use client"` split, Server Action input validation | [nextjs-app-router.CLAUDE.md](templates/nextjs-app-router.CLAUDE.md) |
| **Python + FastAPI** | `ruff` + `mypy` + `pytest`, Alembic migration safety, no bare `except:` | [python-fastapi.CLAUDE.md](templates/python-fastapi.CLAUDE.md) |
| **Cloudflare Workers + D1** | Staging-first deploys, `.bind()` SQL safety, protected Worker bindings | [cloudflare-worker-d1.CLAUDE.md](templates/cloudflare-worker-d1.CLAUDE.md) |
| **Universal Multi-Agent** | Single source of truth in `AGENTS.md` with `@AGENTS.md` import in `CLAUDE.md` | [AGENTS-universal.md](templates/AGENTS-universal.md) |

---

## Why Specific Rules Outperform Generic Prompts

<details>
<summary><strong>See 3 real examples (vague prompt vs. enforceable rule)</strong></summary>

| What Agents Usually Ignore | What Agents Actually Follow |
| :--- | :--- |
| *"Write clean, maintainable code"* | *"Use early returns; no `any` casts; never leave an empty `catch {}` block"* |
| *"Make sure tests pass"* | *"Run `npm run typecheck && npm test -- --run` and confirm exit code `0`"* |
| *"Rate answer quality from 1 to 10"* | *"Extract up to 10 atomic claims (`SUPPORTED`/`CONTRADICTED`/`UNSUPPORTED`) + binary JSON checks"* |

</details>

---

## Built-In CLI Validator & Security Scanner (Pure Python Stdlib)

Run the validator on this repo, or point it at your own skills repository in CI:

```bash
python scripts/validate_skills.py
# Or check another repo:
python scripts/validate_skills.py /path/to/your-repo
```

Every run checks all `SKILL.md`, `references/`, `scripts/`, and `templates/` files for:
- Valid `agentskills.io` frontmatter (`name` format, folder match, length caps, no XML tags) and explicit negative triggers.
- Broken relative links inside `SKILL.md` files.
- **Unicode Tag Smuggling (`U+E0000-U+E007F`)**: flags hidden invisible instructions and decodes the payload directly in the output.
- Zero-width and Trojan Source BiDi override characters (`U+200B-U+200F`, `U+202A-U+202E`, `U+2066-U+2069`).
- Remote pipe-to-shell commands (`curl | bash`, `base64 -d | sh`), Markdown image exfiltration URLs, credential path reads (`~/.ssh`, `~/.aws`), and prompt-injection strings.
- Template length (`<=80` lines) plus `Quick Commands` and `Do-Not-Touch` sections.

### Extra CLI Utilities (All Pure Python Stdlib, Zero Dependencies)

```bash
# Run the full unit & security regression test suite
python -m unittest discover -s tests -v

# Auto-discover and audit all MCP configs on your machine (Claude, Cursor, Windsurf, VS Code, Copilot)
python skills/mcp-config-auditor/scripts/audit_mcp_config.py --discover

# Scan an exported MCP tools/list manifest for OWASP MCP03 Tool Poisoning & Shadowing (supports SARIF 2.1.0)
python skills/mcp-config-auditor/scripts/audit_mcp_config.py --scan-manifest tools.json --format sarif

# Scan any third-party skill folder before installing it (Markdown + Python AST + JS/TS + Shell)
python skills/skill-security-auditor/scripts/scan_skill.py /path/to/skill-folder --format markdown

# Check Cohen's kappa on your LLM judge eval CSV (UTF-8 / Excel BOM safe)
python skills/llm-judge-no-length-bias/scripts/cohen_kappa.py your_eval_results.csv
```

---

## More Agent Skills & Prompt Tools

Built by the team behind **Joresh**. If you want more ready-to-use agent skills, multilingual guides (**EN / PT-BR / RU / FA / HI**), or an interactive prompt & agent builder:
- **28 Agent Skills Directory:** [www.joresh.buzz/en/skills](https://www.joresh.buzz/en/skills)
- **Technical Guides:** [CLAUDE.md & AGENTS.md Playbook](https://www.joresh.buzz/en/blog/claude-md-agents-md-guide) · [Unbiased LLM-as-a-Judge Rubrics](https://www.joresh.buzz/en/blog/llm-as-a-judge-rubrics-no-length-bias) · [Auditing GitHub Agent Skills](https://www.joresh.buzz/en/blog/github-agent-skills-guide)
- **Try Joresh Free (Web & Telegram):** [Joresh Studio](https://www.joresh.buzz) · [@JoreshPromptBot](https://t.me/JoreshPromptBot)

---

## Contributing & License

Pull requests for practical skills and short stack templates are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Released under the [MIT License](LICENSE).
