# Advisory Rules (`CLAUDE.md`) vs. Deterministic Hooks (`.claude/settings.json`)

Use this reference when deciding whether an instruction belongs in `CLAUDE.md`, `.claude/rules/`, or a Claude Code Hook.

## Decision Matrix

| Requirement | Put In | Why |
| :--- | :--- | :--- |
| Build/test/lint commands & project quirks | Root `CLAUDE.md` | Needed on nearly every task; compact (`40–80` lines). |
| Subsystem conventions (e.g., `src/api/**` or `db/**`) | `.claude/rules/<name>.md` or `subdir/CLAUDE.md` | Loaded only when touching matching paths; avoids context dilution. |
| Block edits to `.env`, lockfiles, or applied migrations | `PreToolUse` Hook | Prose can be overlooked under long context; a hook exits non-zero and blocks the write deterministically. |
| Auto-format or lint every edited file | `PostToolUse` Hook | Eliminates style rules from `CLAUDE.md` completely. |
| Require tests/typecheck before the agent stops | `Stop` Hook | Guarantees verification rather than hoping the agent remembers. |

## Scoped Rule Example (`.claude/rules/sql-migrations.md`)

```markdown
---
paths:
  - "db/migrations/**"
  - "src/db/**"
---
- Never edit an already-applied migration file; create a new timestamped migration instead.
- All queries must use parameterized bindings (no string interpolation).
```

## Deterministic Hook Examples (`.claude/settings.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -c \"import json,sys; p=json.load(sys.stdin).get('tool_input',{}).get('file_path',''); sys.exit(2 if any(k in p for k in ('.env','migrations/applied')) else 0)\""
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -c \"import json,subprocess,sys; p=json.load(sys.stdin).get('tool_input',{}).get('file_path',''); p and subprocess.run(['npx','prettier','--write',p],check=False)\""
          }
        ]
      }
    ]
  }
}
```

> **Note:** Exit code `2` in a `PreToolUse` hook blocks the tool call and feeds stderr back to the agent as a correction.
