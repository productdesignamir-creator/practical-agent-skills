#!/usr/bin/env python3
"""Zero-dependency CLI validator for agentskills.io SKILL.md files and CLAUDE.md templates.

Usage:
    python scripts/validate_skills.py [repo_path]
"""
import re
import sys
from pathlib import Path

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
DANGEROUS_PATTERNS = [
    (re.compile(r"curl\s+[^\n|]+\|\s*(?:sh|bash|zsh)", re.I), "Remote curl-pipe-shell execution"),
    (re.compile(r"wget\s+[^\n|]+\|\s*(?:sh|bash|zsh)", re.I), "Remote wget-pipe-shell execution"),
    (re.compile(r"rm\s+-rf\s+/(?:\s|$)", re.I), "Destructive root deletion command"),
    (re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I), "Prompt-injection phrase detected"),
    (re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]"), "Hidden zero-width or BiDi override character"),
]

def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return {}, text
    parts = re.split(r"^---\s*$", text, maxsplit=2, flags=re.M)
    if len(parts) < 3:
        return {}, text
    fm_raw, body = parts[1], parts[2]
    data: dict[str, str] = {}
    for line in fm_raw.splitlines():
        if not line.strip() or line.startswith(" ") or line.startswith("#"):
            continue
        k, sep, v = line.partition(":")
        if sep:
            data[k.strip()] = v.strip().strip('"').strip("'")
    return data, body

def validate_repo(root: Path) -> int:
    errors: list[str] = []
    warnings: list[str] = []

    skills = sorted((root / "skills").glob("*/SKILL.md")) if (root / "skills").is_dir() else []
    templates = sorted((root / "templates").glob("*.md")) if (root / "templates").is_dir() else []

    if not skills:
        errors.append("No skills/*/SKILL.md files found.")

    for sp in skills:
        rel = sp.relative_to(root).as_posix()
        txt = sp.read_text(encoding="utf-8")
        fm, body = parse_frontmatter(txt)
        folder = sp.parent.name

        name = fm.get("name", "")
        desc = fm.get("description", "")

        if not name:
            errors.append(f"{rel}: missing required `name` in YAML frontmatter")
        else:
            if len(name) > 64:
                errors.append(f"{rel}: `name` exceeds 64 chars ({len(name)})")
            if not NAME_RE.match(name):
                errors.append(f"{rel}: `name` must be lowercase alphanumeric + single hyphens ({name!r})")
            if name != folder:
                errors.append(f"{rel}: `name` ({name!r}) must match parent folder ({folder!r})")

        if not desc:
            errors.append(f"{rel}: missing required `description` in YAML frontmatter")
        else:
            if len(desc) > 1024:
                errors.append(f"{rel}: `description` exceeds 1024 chars ({len(desc)})")
            if "<" in desc and ">" in desc:
                errors.append(f"{rel}: `description` must not contain XML/HTML tags")
            if not re.search(r"do not use|don't use|not for", desc, re.I):
                warnings.append(f"{rel}: `description` lacks an explicit negative trigger ('Do not use for...')")

        words = len(body.split())
        if words > 4000:
            errors.append(f"{rel}: body too long ({words} words > 4000 spec guideline)")

        for pat, msg in DANGEROUS_PATTERNS:
            if pat.search(txt):
                errors.append(f"{rel}: SECURITY FLAG — {msg}")

    for tp in templates:
        rel = tp.relative_to(root).as_posix()
        txt = tp.read_text(encoding="utf-8")
        lines = len(txt.splitlines())
        if lines > 80:
            errors.append(f"{rel}: template too long ({lines} lines > 80-line lean target)")
        if "Do-Not-Touch" not in txt:
            errors.append(f"{rel}: missing `Do-Not-Touch` guardrails section")
        if "Quick Commands" not in txt:
            errors.append(f"{rel}: missing `Quick Commands` verification section")

    print(f"Validated {len(skills)} skill(s) and {len(templates)} template(s) in {root}")
    for w_msg in warnings:
        print(f"  WARN : {w_msg}")
    for e_msg in errors:
        print(f"  ERROR: {e_msg}")

    if not errors:
        print(f"PASS: {len(skills)}/{len(skills)} SKILL.md specs valid, {len(templates)}/{len(templates)} templates lean (<80 lines), 0 security flags.")
        return 0
    print(f"FAIL: {len(errors)} error(s) found.")
    return 1

if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    sys.exit(validate_repo(target))
