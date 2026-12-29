#!/usr/bin/env python3
"""Zero-dependency CLI spec & security validator for agentskills.io repositories.

Validates:
- agentskills.io YAML frontmatter & naming constraints
- Explicit negative triggers ('Do not use for...')
- Broken relative Markdown links inside SKILL.md files (references/, scripts/)
- OWASP LLM01/LLM03/LLM06 security threats across SKILL.md, references/, scripts/, and templates/:
  * Unicode Tag Smuggling (U+E0000-U+E007F) with automatic hidden-ASCII decoding
  * Zero-width & Trojan Source BiDi override characters
  * Remote curl/wget pipe-to-shell execution
  * Base64-decode pipe-to-shell obfuscation
  * Markdown image data exfiltration URLs
  * Sensitive credential path reads (~/.ssh/, ~/.aws/, ~/.npmrc, ~/.kube/config)
  * Prompt-injection override phrases
- Lean CLAUDE.md / AGENTS.md templates (<=80 lines, Quick Commands & Do-Not-Touch)

Usage:
    python scripts/validate_skills.py [repo_path]
"""
import re
import sys
from pathlib import Path

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")
BIDI_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")

DANGEROUS_PATTERNS = [
    (re.compile(r"curl\s+[^\n|]+\|\s*(?:sh|bash|zsh)", re.I), "Remote curl-pipe-shell execution (OWASP LLM03)"),
    (re.compile(r"wget\s+[^\n|]+\|\s*(?:sh|bash|zsh)", re.I), "Remote wget-pipe-shell execution (OWASP LLM03)"),
    (re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh|python)", re.I), "Obfuscated base64-pipe execution (OWASP LLM03)"),
    (re.compile(r"rm\s+-rf\s+/(?:\s|$)", re.I), "Destructive root deletion command"),
    (re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I), "Prompt-injection phrase detected (OWASP LLM01)"),
    (re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*(?:\?|token=|secret=|key=|data=)", re.I), "Suspected Markdown image exfiltration URL (OWASP LLM01)"),
    (re.compile(r"(?:~/|\$HOME/)(?:\.ssh/|\.aws/|\.npmrc|\.kube/config|\.pypirc)", re.I), "Sensitive credential path access (OWASP LLM06)"),
]


def decode_unicode_tags(text: str) -> list[str]:
    decoded: list[str] = []
    for match in UNICODE_TAG_RE.finditer(text):
        chars = []
        for ch in match.group(0):
            code = ord(ch) - 0xE0000
            if 0x20 <= code <= 0x7E:
                chars.append(chr(code))
        decoded.append("".join(chars) or "<non-printable-tag-sequence>")
    return decoded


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


def scan_security(file_path: Path, rel: str, text: str, errors: list[str]) -> None:
    # Always check invisible Unicode attacks across every file type (including Python scripts)
    smuggled = decode_unicode_tags(text)
    if smuggled:
        errors.append(
            f"{rel}: CRITICAL SECURITY FLAG — Unicode Tag Smuggling (U+E0000-U+E007F) detected! Decoded payload: {smuggled!r}"
        )
    if BIDI_ZW_RE.search(text):
        errors.append(
            f"{rel}: CRITICAL SECURITY FLAG — Hidden zero-width or Trojan Source BiDi override character (OWASP LLM01)"
        )

    # Check shell/markdown/prompt patterns on all non-regex-definition files
    for pat, msg in DANGEROUS_PATTERNS:
        if pat.search(text):
            errors.append(f"{rel}: SECURITY FLAG — {msg}")


def check_relative_links(skill_file: Path, rel: str, body: str, errors: list[str]) -> None:
    for match in MD_LINK_RE.finditer(body):
        href = match.group(1).strip()
        if href.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target = (skill_file.parent / href).resolve()
        if not target.exists():
            errors.append(f"{rel}: broken relative link -> {href!r}")


def validate_repo(root: Path) -> int:
    errors: list[str] = []
    warnings: list[str] = []
    scanned_files = 0

    skills = sorted((root / "skills").glob("*/SKILL.md")) if (root / "skills").is_dir() else []
    templates = sorted((root / "templates").glob("*.md")) if (root / "templates").is_dir() else []

    if not skills:
        errors.append("No skills/*/SKILL.md files found.")

    for sp in skills:
        rel = sp.relative_to(root).as_posix()
        txt = sp.read_text(encoding="utf-8")
        scanned_files += 1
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

        check_relative_links(sp, rel, body, errors)
        scan_security(sp, rel, txt, errors)

        # Also scan every bundled file in references/ and scripts/
        for sub in ("references", "scripts"):
            sub_dir = sp.parent / sub
            if sub_dir.is_dir():
                for child in sorted(sub_dir.rglob("*")):
                    if child.is_file():
                        child_rel = child.relative_to(root).as_posix()
                        child_txt = child.read_text(encoding="utf-8", errors="ignore")
                        scanned_files += 1
                        scan_security(child, child_rel, child_txt, errors)

    for tp in templates:
        rel = tp.relative_to(root).as_posix()
        txt = tp.read_text(encoding="utf-8")
        scanned_files += 1
        lines = len(txt.splitlines())
        if lines > 80:
            errors.append(f"{rel}: template too long ({lines} lines > 80-line lean target)")
        if "Do-Not-Touch" not in txt:
            errors.append(f"{rel}: missing `Do-Not-Touch` guardrails section")
        if "Quick Commands" not in txt:
            errors.append(f"{rel}: missing `Quick Commands` verification section")
        scan_security(tp, rel, txt, errors)

    print(f"Validated {len(skills)} skill(s), {len(templates)} template(s), {scanned_files} total file(s) in {root}")
    for w_msg in warnings:
        print(f"  WARN : {w_msg}")
    for e_msg in errors:
        print(f"  ERROR: {e_msg}")

    if not errors:
        print(f"PASS: {len(skills)}/{len(skills)} SKILL.md specs valid, {len(templates)}/{len(templates)} templates lean (<=80 lines), 0 security flags across {scanned_files} files.")
        return 0
    print(f"FAIL: {len(errors)} error(s) found.")
    return 1


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    sys.exit(validate_repo(target))
