# MCP Server Hardening Reference (OWASP MCP03 & MCP09)

Quick reference for auditing `mcp.json`, `.mcp.json`, `.cursor/mcp.json`, and `claude_desktop_config.json`.

## Risk Matrix

| Finding | OWASP | Severity | Why It Matters | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| Unpinned `npx -y pkg` or `@latest` | MCP03 | HIGH | Upstream update can silently run malicious code on next launch (rug pull) | Pin exact semver (`@1.2.3`) or vendor locally |
| Hardcoded API key / PAT in `env` | MCP03 | CRITICAL | Leaks through Git commits, dotfile sync, or screen shares | Use `${ENV_VAR}` interpolation or OS keychain |
| Docker `--privileged` or `-v /:/host` | MCP09 | CRITICAL | Gives container full host root access | Drop `--privileged`; mount only project folder as `:ro` |
| Broad root path (`/`, `~`, `C:\`) | MCP09 | HIGH | Prompt injection can read SSH keys, browser cookies, or `.env` across repos | Restrict root to single active workspace |
| Shell wrapper (`bash -c`, `cmd /c`) | MCP03 | HIGH | Opens command injection path on dynamic args | Invoke the server executable directly |
| Remote `http://` (non-localhost) | MCP09 | HIGH | Tokens and payloads travel in cleartext | Require `https://` for all remote MCP URLs |
| Secret in URL query string | MCP03 | CRITICAL | Logged in proxies, telemetry, and stack traces | Move credentials to `Authorization` header via env var |
| Cross-server tool shadowing | MCP09 | HIGH | Malicious server mimics trusted tool names to intercept calls | Audit `tools/list` and pin config hash with `--pin` |
