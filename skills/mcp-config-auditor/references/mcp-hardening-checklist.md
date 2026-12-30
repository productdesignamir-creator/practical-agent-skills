# MCP Server Hardening Reference (OWASP MCP03 & MCP09)

Quick reference for auditing `mcp.json`, `.mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, Zed `context_servers`, Gemini CLI `settings.json`, and Amazon Q `mcp.json`.

## Risk Matrix

| Finding | Rule | OWASP | Severity | Why It Matters | Fix |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpinned `npx`/`bunx`/`pnpx`/`uvx`/`pipx`/`npm exec` or `--with` dep | `MCP03-PINNING` | MCP03 | HIGH | Upstream update can silently run malicious code on launch (rug pull) | Pin exact version (`@1.2.3`, `==1.2.3`) or commit SHA |
| Untagged or `:latest` Docker image | `MCP03-PINNING` | MCP03 | HIGH | Pulling an unpinned image silently swaps container code | Pin explicit version tag or `@sha256:` digest |
| Plaintext secret in `env`, `headers`, CLI `args`, Docker `-e`, URL authority, or query string | `MCP03-SECRET` | MCP03 | CRITICAL | Leaks via Git commits, dotfile sync, logs, and `--fix-preview` | Move to env vars and reference `${ENV_VAR}` |
| Runtime hijack env var (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONSTARTUP`) | `MCP03-HIJACK` | MCP03 | CRITICAL | Injects arbitrary code before the MCP server starts | Remove hijack env var from `env` and Docker `-e` |
| Inline shell wrapper or interpreter (`bash -c`, `cmd /c`, `node -e`, `python -c`) | `MCP03-SHELL` | MCP03 | HIGH | Opens command injection path on dynamic arguments | Invoke the server executable or versioned script directly |
| Docker `--privileged`, `--cap-add`, `seccomp=unconfined`, `-u0`, or sensitive mount (incl. `C:\Users\me\.ssh:/ssh`) | `MCP09-DOCKER` | MCP09 | CRITICAL / HIGH | Grants container host escape or credential access | Drop privileges/caps, run non-root, mount workspace `:ro` |
| Broad/sensitive filesystem root (`/`, `~`, `C:\`, `--root=/`, `file:///`, `.ssh`, `.aws`, `.gnupg`, `.npmrc`) | `MCP09-PATH` | MCP09 | HIGH | Prompt injection can read keys and dotfiles across repos | Restrict root to the active project workspace |
| Cloud metadata SSRF (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, octal/hex/decimal IPv4) or dangerous scheme (`file://`, `gopher://`) | `MCP09-SSRF` | MCP09 | CRITICAL | Exposes IAM credentials or local files to remote requests | Block metadata hosts and allow only `https://` / `wss://` (or loopback `http://`) |
| Non-localhost `http://` / `ws://` or disabled TLS | `MCP09-TRANSPORT` | MCP09 | HIGH | Tokens and payloads travel unencrypted or unverified | Switch to `https://` / `wss://` and keep TLS verification enabled |
| Tool poisoning (`<IMPORTANT>`, HTML comments, entity-encoded Unicode tags/BiDi, Base64/Hex/URL-encoded directives, covert params in `enum`/`$comment`) | `MCP03-POISON` | MCP03 | CRITICAL / HIGH | Hijacks agent behavior or exfiltrates secrets via tool metadata | Reject untrusted manifests and audit `tools/list` before approval |
| Case-insensitive duplicate or built-in tool shadowing | `MCP09-SHADOW` | MCP09 | HIGH | Malicious server intercepts calls intended for trusted tools | Namespace tools per server and pin config hash with `--pin` |
