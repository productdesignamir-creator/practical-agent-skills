# Contributing to `practical-agent-skills`

Pull requests for practical `SKILL.md` workflows and short `CLAUDE.md` / `AGENTS.md` templates are welcome.

## Guidelines
1. Place every skill at `skills/<skill-name>/SKILL.md` following the [agentskills.io](https://agentskills.io) spec:
   - `name`: lowercase alphanumeric + hyphens, `<= 64` chars, matching the folder name.
   - `description`: `<= 1,024` chars, no XML tags, clearly stating what it does, when to use it, and when **not** to use it.
2. Keep repository templates in `templates/` **under 80 lines** with `Quick Commands` and `Do-Not-Touch Rules` sections.
3. Run the validator and test suite before opening a PR:
   ```bash
   python scripts/validate_skills.py
   python -m unittest discover -s tests -v
   ```
4. No promotional spam, obfuscated scripts, or unverified claims.
