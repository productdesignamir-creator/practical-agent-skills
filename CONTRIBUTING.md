# Contributing to `practical-agent-skills`

Contributions of genuinely useful, battle-tested `SKILL.md` workflows and lean `CLAUDE.md` / `AGENTS.md` templates are welcome.

## Requirements
1. Every skill must live at `skills/<skill-name>/SKILL.md` and follow the [agentskills.io](https://agentskills.io) open specification:
   - `name`: lowercase alphanumeric + hyphens, `<= 64` chars, matching the folder name.
   - `description`: `<= 1,024` chars, no XML tags, must state **what it does**, **when to use it**, and **when NOT to use it** (negative trigger).
2. Every repository template in `templates/` must stay **under 80 lines** and include `Quick Commands` and `Do-Not-Touch Rules`.
3. Run the validator before opening a PR:
   ```bash
   python scripts/validate_skills.py
   ```
4. No promotional spam, obfuscated scripts, or unverified claims.
