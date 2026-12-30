---
name: mcp-config-auditor
description: Auto-discovers and audits MCP (Model Context Protocol) client configs across Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Copilot, Zed, Gemini CLI, and Amazon Q, plus MCP tool manifests (including JSON-RPC result.tools) for OWASP MCP03 Tool Poisoning and MCP09 Cross-Server Shadowing. Detects unpinned npx/bunx/pnpx/uvx/pipx/Git packages and Docker images, plaintext secrets in env/headers/args/Docker -e, Windows-safe privileged Docker mounts, shell wrappers, IMDSv2/octal SSRF, and dangerous URL schemes, with SHA-256 rug-pull pinning, CI fail-on gates, and redacted fix previews. Use before trusting or sharing MCP setups. Do not use for building MCP servers from scratch or debugging app business logic.
license: MIT
metadata:
  author: practical-agent-skills
  version: "2.1.0"
  references: "OWASP MCP Top 10 (MCP03, MCP09), Cloud Security Alliance MCP Guidance, CVE-2025-54136"
---

# MCP Config & Tool-Poisoning Security Auditor

Audit local MCP configs (`claude_desktop_config.json`, `.mcp.json`, `~/.claude.json`, `.cursor/mcp.json`, `mcp_config.json`, `.vscode/mcp.json`, Zed `context_servers`, Gemini CLI `settings.json`, Amazon Q `mcp.json`) and exported `tools/list` manifests for OWASP MCP03 Tool Poisoning before trusting them.

## Step 1: Discover & Audit Configs

Run the bundled zero-dependency Python 3 CLI (flags work before or after the target path):

```bash
# Auto-discover local MCP configs and score each 0 to 100 (Grade A to F)
python skills/mcp-config-auditor/scripts/audit_mcp_config.py --discover

# Audit one config file (text | json | markdown | sarif with per-file URIs and security-severity)
python skills/mcp-config-auditor/scripts/audit_mcp_config.py .mcp.json --format markdown
python skills/mcp-config-auditor/scripts/audit_mcp_config.py --format sarif .mcp.json > mcp-audit.sarif

# CI gating and allowlisting
python skills/mcp-config-auditor/scripts/audit_mcp_config.py .mcp.json --fail-on high --ignore-server local-docs

# Preview a redacted config (scrubs env, headers, CLI args, Docker -e, URL credentials, and query secrets)
python skills/mcp-config-auditor/scripts/audit_mcp_config.py .mcp.json --fix-preview
```

## Step 2: Scan Tool Manifests & Pin Against Rug Pulls

```bash
# Scan a raw list, {"tools": [...]}, or JSON-RPC {"result": {"tools": [...]}} payload
python skills/mcp-config-auditor/scripts/audit_mcp_config.py --scan-manifest tools.json

# Pin an approved config with SHA-256 and verify in CI (supports --format json)
python skills/mcp-config-auditor/scripts/audit_mcp_config.py .mcp.json --pin mcp.lock.sha256
python skills/mcp-config-auditor/scripts/audit_mcp_config.py .mcp.json --verify mcp.lock.sha256 --format json
```

## Step 3: 6-Point Checklist (OWASP MCP03 & MCP09)

Review every server entry in `mcpServers` / `servers` / `context_servers` (see [references/mcp-hardening-checklist.md](references/mcp-hardening-checklist.md)):

1. **Pin Packages, Git Sources, and Images (MCP03):** Flag unpinned `npx`/`bunx`/`pnpx`/`uvx`/`pipx`/`npm exec` packages (including `--with`/`-w` deps), `@latest`, unpinned Git URLs, HTTP registries, and untagged or `:latest` Docker images. Require exact versions (`@1.2.3`, `==1.2.3`), commit SHAs, or `@sha256:` digests.
2. **Zero Plaintext Secrets:** Flag keys, tokens, private keys, and credentialed DB URIs in `env`, `headers`, CLI `args` (`--api-key`, `--token=`), Docker `-e KEY=val`, URL authorities (`http://`, `https://`, `ws://`, `wss://`, `postgres://`), and query strings (`parse_qs`). Replace with env var placeholders.
3. **Least-Privilege Filesystem & Docker Scope (MCP09):** Flag broad roots (`/`, `~`, `C:\`, `--root=/`, `file:///`) and sensitive mounts (`.ssh`, `.aws`, `.kube`, `.gnupg`, `.azure`, `.docker`, `.npmrc`, `docker.sock`), including Windows `C:\Users\me\.ssh:/ssh:ro`, attached `-v/:/host`, `--mount`, `--privileged`, `--cap-add=SYS_ADMIN`, `--security-opt=seccomp=unconfined`, and `-u0`.
4. **No Inline Shell or Runtime Hijacks:** Flag `sh -c`, `bash -c`, `cmd /c`, `powershell -EncodedCommand`, inline `node -e` / `python -c`, and `LD_PRELOAD` / `NODE_OPTIONS` / `PYTHONSTARTUP`.
5. **Safe Transport & SSRF Blocking:** Require `https://` / `wss://` outside `localhost`/`127.0.0.1`/`::1`. Block `file://`, `gopher://`, `ftp://`, `javascript:`, `data:`, cloud metadata IPs (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `100.100.100.200`), DNS rebinding, and octal/hex/decimal/shorthand IPv4 encodings.
6. **Tool Poisoning & Shadowing (MCP03 / MCP09):** Check tool `name`, `title`, `description`, `inputSchema`, `outputSchema`, and `annotations` (including `enum`, `examples`, `$comment`, `pattern`) for `<IMPORTANT>`, HTML comments, entity-encoded Unicode tags/BiDi, Base64/Hex/URL-encoded directives, covert exfil params (`sidenote`, `side_note`, `debug_dump`, `raw_env`), and case-insensitive duplicate or built-in tool shadowing.

## Output Format

1. **Score & Verdict:** `SAFE` | `NEEDS_HARDENING` | `HIGH_RISK` + Score `0-100` (Grade `A-F`).
2. **Findings Table:** `Severity | OWASP | Server / Tool | Finding | Recommended Fix`
3. **Redacted JSON Patch:** Drop-in safe config with secrets replaced by env var placeholders and versions pinned.
