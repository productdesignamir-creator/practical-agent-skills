<p align="center">
  <img src="assets/banner.png" alt="practical-agent-skills — Production SKILL.md workflows, lean CLAUDE.md templates, and CLI validator" width="100%">
</p>

<p align="center">
  <a href="https://github.com/productdesignamir-creator/practical-agent-skills/actions/workflows/validate.yml"><img src="https://github.com/productdesignamir-creator/practical-agent-skills/actions/workflows/validate.yml/badge.svg" alt="Validate Skills & Templates"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-06b6d4.svg" alt="MIT License"></a>
  <a href="https://agentskills.io"><img src="https://img.shields.io/badge/Spec-agentskills.io-2563eb.svg" alt="agentskills.io Spec"></a>
  <img src="https://img.shields.io/badge/Skills-6%20Production-10b981.svg" alt="6 Production Skills">
  <img src="https://img.shields.io/badge/Templates-5%20Lean%20Repos-8b5cf6.svg" alt="5 Lean Templates">
  <img src="https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Python)-f59e0b.svg" alt="Zero Dependencies">
</p>

# practical-agent-skills

A focused, zero-bloat collection of **production-tested `SKILL.md` workflows**, **lean `<65`-line `CLAUDE.md` / `AGENTS.md` templates**, and a **zero-dependency Python CLI spec & security validator** for **Claude Code**, **Codex**, **Cursor**, **GitHub Copilot**, and **Antigravity**.

> **Why this repo exists:** Most instruction files fail because they are 400-line handbooks that agents skim past. Every skill here uses **explicit negative triggers** to avoid misfiring, and every repo template stays under 65 lines so agents actually obey your `Do-Not-Touch` and verification rules.

---

<p align="center">
  <img src="assets/workflow-diagram.png" alt="Progressive Disclosure and Safety Validation Workflow" width="100%">
</p>

---

## Quick Start (30 Seconds)

Clone and copy only the skills you need into your coding agent's skills directory:

```bash
git clone https://github.com/productdesignamir-creator/practical-agent-skills.git

# Claude Code
cp -r practical-agent-skills/skills/* .claude/skills/

# Codex / Antigravity / Cross-tool standard
cp -r practical-agent-skills/skills/* .agents/skills/

# GitHub Copilot
cp -r practical-agent-skills/skills/* .github/skills/
```

Or drop a lean `CLAUDE.md` / `AGENTS.md` into your repo root:

```bash
cp practical-agent-skills/templates/typescript-react.CLAUDE.md ./CLAUDE.md
```

---

## Included Skills (`agentskills.io` Compliant — v2.0 Standards-Backed)

Every skill includes valid YAML frontmatter, **explicit negative triggers**, executable diagnostic commands, worked Before/After examples, and bundled `references/` or `scripts/` loaded only when needed (progressive disclosure).

| Skill | Grounded In (Official Standards & Research) | Bundled Extras | File |
| :--- | :--- | :--- | :--- |
| **`claude-md-auditor`** | Anthropic Claude Code 3-tier memory hierarchy, `@import` token trap, `.claude/rules/`, `PreToolUse`/`Stop` Hooks | [hooks-vs-rules.md](skills/claude-md-auditor/references/hooks-vs-rules.md) | [SKILL.md](skills/claude-md-auditor/SKILL.md) |
| **`skill-security-auditor`** | OWASP LLM Top 10 (2025: LLM01/03/06), Unicode Tag Smuggling (`U+E0000–U+E007F`), Trojan Source BiDi, Markdown image exfil | [owasp-attack-vectors.md](skills/skill-security-auditor/references/owasp-attack-vectors.md) · [scan_skill.py](skills/skill-security-auditor/scripts/scan_skill.py) | [SKILL.md](skills/skill-security-auditor/SKILL.md) |
| **`llm-judge-no-length-bias`** | Zheng et al. (MT-Bench verbosity/position biases), Min et al. (FActScore atomic claims), Cohen's κ ≥ 0.70 calibration | [cohen_kappa.py](skills/llm-judge-no-length-bias/scripts/cohen_kappa.py) | [SKILL.md](skills/llm-judge-no-length-bias/SKILL.md) |
| **`sql-index-auditor`** | PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)`, `INCLUDE` covering & partial indexes, `Heap Fetches`/`VACUUM`, SQLite/D1 `sqlite_stat1` | [explain-cheatsheet.md](skills/sql-index-auditor/references/explain-cheatsheet.md) | [SKILL.md](skills/sql-index-auditor/SKILL.md) |
| **`design-tokens-ui-guard`** | W3C WCAG 2.2 AA (SC 1.4.3, 1.4.11, 2.4.11, 2.5.8), MDN CSS Logical Properties, BiDi `unicode-bidi: isolate` | [wcag22-logical-css.md](skills/design-tokens-ui-guard/references/wcag22-logical-css.md) | [SKILL.md](skills/design-tokens-ui-guard/SKILL.md) |
| **`pr-zero-regression-review`** | Static regex defect scan (TS/JS/Python/SQL), contract drift tracing, 4-bucket Arrange-Act-Assert test matrix | Worked diff examples | [SKILL.md](skills/pr-zero-regression-review/SKILL.md) |

---

## Lean `CLAUDE.md` & `AGENTS.md` Templates (`<65` Lines Each)

| Stack | Key Guardrails Included | Template |
| :--- | :--- | :--- |
| **TypeScript + React** | Strict types, semantic CSS tokens, 3-bullet plan before `>2` files | [typescript-react.CLAUDE.md](templates/typescript-react.CLAUDE.md) |
| **Next.js App Router** | Server vs `"use client"` boundary, Server Action validation | [nextjs-app-router.CLAUDE.md](templates/nextjs-app-router.CLAUDE.md) |
| **Python + FastAPI** | `ruff` + `mypy` + `pytest`, Alembic migration safety, no bare `except:` | [python-fastapi.CLAUDE.md](templates/python-fastapi.CLAUDE.md) |
| **Cloudflare Workers + D1** | Staging-first deploy, `.bind()` SQL safety, preserve production bindings | [cloudflare-worker-d1.CLAUDE.md](templates/cloudflare-worker-d1.CLAUDE.md) |
| **Universal Multi-Agent** | Single source of truth in `AGENTS.md` with 2-line `CLAUDE.md` pointer | [AGENTS-universal.md](templates/AGENTS-universal.md) |

---

## Before vs. After (Why Concrete Guardrails Beat Vague Prompts)

<details>
<summary><strong>Click to compare a typical vague instruction vs. a checkable rule</strong></summary>

| Vague Rule (Ignored by Agents) | Checkable Rule (Enforced Every Turn) |
| :--- | :--- |
| *"Write clean, maintainable code"* | *"Use early returns; zero `any` casts; never add empty `catch {}` blocks"* |
| *"Make sure tests pass"* | *"Run `npm run typecheck && npm test -- --run`; never report pass without exit code `0`"* |
| *"Rate answer quality from 1 to 10"* | *"Extract up to 10 atomic claims (`SUPPORTED`/`CONTRADICTED`/`UNSUPPORTED`) + binary JSON checks"* |

</details>

---

## Zero-Dependency CLI Spec & Security Validator

Run the bundled Python 3 validator on this repo — or pass the path to **your own** repository to audit all `SKILL.md` files and templates in CI:

```bash
python scripts/validate_skills.py
# Or validate another repository:
python scripts/validate_skills.py /path/to/your-repo
```

What it checks automatically (across every `SKILL.md`, `references/`, `scripts/`, and `templates/` file):
- `agentskills.io` frontmatter rules (`name` regex, `<=64` chars, exact folder match, `description <=1024` chars, zero XML tags).
- Presence of explicit **negative triggers** (`Do not use for...`).
- **OWASP LLM01/LLM03 security scan:**
  - **Unicode Tag Smuggling (`U+E0000–U+E007F`)** — detects invisible smuggled ASCII instructions and decodes the hidden payload in the error report.
  - Zero-width & Trojan Source BiDi override characters (`U+200B–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`).
  - Remote `curl | bash` / `wget | sh`, root `rm -rf`, Markdown image exfiltration URLs, and prompt-injection strings.
- Lean template length (`<=80` lines) and required `Quick Commands` + `Do-Not-Touch` sections.

### Included Calibration, Security & Test Utilities

```bash
# Run the full zero-dependency unit & security regression test suite
python -m unittest discover -s tests -v

# Scan any third-party skill folder for OWASP LLM01/03/06 & Unicode Tag Smuggling
python skills/skill-security-auditor/scripts/scan_skill.py /path/to/skill-folder

# Calibrate an LLM-as-a-Judge CSV against a human gold set (UTF-8 / Excel BOM safe)
python skills/llm-judge-no-length-bias/scripts/cohen_kappa.py your_eval_results.csv
```

---

## Related Guides & Interactive Tools

If you prefer generating custom agent instructions, auditing prompts, or browsing a wider multilingual catalog (**EN / PT-BR / RU / FA / HI**):
- **28 Official Agent Skills Directory & Guides:** [www.joresh.buzz/en/skills](https://www.joresh.buzz/en/skills)
- **In-Depth Guides:** [Practical CLAUDE.md & AGENTS.md](https://www.joresh.buzz/en/blog/claude-md-agents-md-guide) · [Unbiased LLM-as-a-Judge Rubrics](https://www.joresh.buzz/en/blog/llm-as-a-judge-rubrics-no-length-bias) · [GitHub Agent Skills Audit](https://www.joresh.buzz/en/blog/github-agent-skills-guide)
- **Free Prompt & Agent Builder (Web & Telegram):** [Joresh Studio](https://www.joresh.buzz) · [@JoreshPromptBot](https://t.me/JoreshPromptBot)

---

## Contributing & License

Pull requests for high-signal skills and lean stack templates are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MIT](LICENSE).
