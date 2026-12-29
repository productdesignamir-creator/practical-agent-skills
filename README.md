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

## Included Skills (`agentskills.io` Compliant)

Every skill includes valid YAML frontmatter, clear trigger conditions, **explicit negative triggers**, and structured output rubrics.

| Skill | What It Solves | Best Trigger Phrase | File |
| :--- | :--- | :--- | :--- |
| **`claude-md-auditor`** | Trims bloated 300+ line repo instructions into `<80`-line executable checklists | *"Audit and trim my CLAUDE.md"* | [SKILL.md](skills/claude-md-auditor/SKILL.md) |
| **`skill-security-auditor`** | 5-point security check on third-party `SKILL.md` repos before installing | *"Audit this SKILL.md for safety"* | [SKILL.md](skills/skill-security-auditor/SKILL.md) |
| **`llm-judge-no-length-bias`** | Removes verbosity & position bias from LLM evals via atomic claims + JSON | *"Write an unbiased LLM judge rubric"* | [SKILL.md](skills/llm-judge-no-length-bias/SKILL.md) |
| **`pr-zero-regression-review`** | Catches silent `catch {}`, `any` leaks, contract drift & missing edge-case tests | *"Review this diff for regressions"* | [SKILL.md](skills/pr-zero-regression-review/SKILL.md) |
| **`sql-index-auditor`** | Diagnoses slow PostgreSQL/SQLite queries & proposes composite indexes | *"Audit this slow SQL query"* | [SKILL.md](skills/sql-index-auditor/SKILL.md) |
| **`design-tokens-ui-guard`** | Blocks raw hex leaks, enforces Dark/Light WCAG AA & logical RTL/LTR CSS | *"Check this UI for token drift"* | [SKILL.md](skills/design-tokens-ui-guard/SKILL.md) |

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

What it checks automatically:
- `agentskills.io` frontmatter rules (`name` regex, `<=64` chars, exact folder match, `description <=1024` chars, zero XML tags).
- Presence of explicit **negative triggers** (`Do not use for...`).
- **Security scan** for remote `curl | bash` / `wget | sh`, root `rm -rf`, hidden zero-width/BiDi Unicode overrides, and prompt-injection strings.
- Lean template length (`<=80` lines) and required `Quick Commands` + `Do-Not-Touch` sections.

---

## Related Guides & Interactive Tools

If you prefer generating custom agent instructions, auditing prompts, or browsing a wider multilingual catalog (**EN / PT-BR / RU / FA / HI**):
- **28 Official Agent Skills Directory & Guides:** [www.joresh.buzz/en/skills](https://www.joresh.buzz/en/skills)
- **In-Depth Guides:** [Practical CLAUDE.md & AGENTS.md](https://www.joresh.buzz/en/blog/claude-md-agents-md-guide) · [Unbiased LLM-as-a-Judge Rubrics](https://www.joresh.buzz/en/blog/llm-as-a-judge-rubrics-no-length-bias) · [GitHub Agent Skills Audit](https://www.joresh.buzz/en/blog/github-agent-skills-guide)
- **Free Prompt & Agent Builder (Web & Telegram):** [Joresh Studio](https://www.joresh.buzz) · [@JoreshPromptBot](https://t.me/JoreshPromptBot)

---

## Contributing & License

Pull requests for high-signal skills and lean stack templates are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MIT](LICENSE).
