# security-audit-mcp

Unified security-audit MCP server: skill/plugin auditing, prompt-injection
scanning, and dependency supply-chain risk reports — usable from Claude, Codex,
Devin, Antigravity, and any MCP-capable client.

## Tools

- `audit_skill` — audit a skill/plugin directory before installation (PASS/WARN/FAIL with file:line findings)
- `scan_prompt_injection` — prompt-injection and hidden-character scan for markdown/text
- `audit_installed_skills` — fleet scan of all installed agent skills
- `supply_chain_audit` — dependency supply-chain report (wraps Trail of Bits collector)

## Run

```sh
uvx security-audit-mcp
```

or from source: `uv run --project <clone>/v1 server.py` — it is a stdio MCP server;
register it in your client's MCP configuration. Full documentation, per-client setup,
security design notes, and Korean documentation(한글 안내):
**https://github.com/dokaeby/security-audit-mcp**

## Design notes

- Built for scanning untrusted content: never follows symlinks when reading scanned
  files, ignores self-suppression markers by default, sanitizes finding excerpts
- Regex engine is Google RE2 — linear-time matching, immune to ReDoS from
  adversarial scanned content

MIT licensed. Consolidates alirezarezvani skill-security-auditor (MIT) and
smartchainark skill-security-audit (MIT) detector logic — see NOTICE.
