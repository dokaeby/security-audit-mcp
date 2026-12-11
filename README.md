# security-audit-mcp

[![English](https://img.shields.io/badge/lang-English-blue)](README.md) [![한국어](https://img.shields.io/badge/lang-한국어-red)](README.ko.md)

Unified security-audit MCP server for AI-agent skills/plugins and project dependencies.
Consolidates four overlapping security-audit skills into deterministic, agent-agnostic
MCP tools — one server, usable from Claude, Codex, Devin, Antigravity and any other
MCP-capable client.

## Layout

- `v1/` — Python implementation (current). stdio transport, Python >= 3.11, dependencies `mcp` + `google-re2`.

## Tools

| Tool | Purpose |
|---|---|
| `audit_skill(path, strict, honor_suppressions)` | Unified skill/plugin audit before installation — command injection, credential harvesting, exfiltration chains, install hooks, hidden characters (zero-width / bidi Trojan-Source / Unicode-Tags ASCII smuggling), prompt injection, base64 payloads, entropy, persistence, IOC matching (SlowMist ClawHub threat intel), typosquatting, structure anomalies. Verdict PASS/WARN/FAIL with file:line findings. |
| `scan_prompt_injection(path)` | Markdown/text-only scan for prompt-injection and hidden-character patterns. |
| `audit_installed_skills(dirs?)` | Fleet scan of every skill installed in the agent skill directories. |
| `supply_chain_audit(project_dir, output_dir?)` | Dependency supply-chain report — wraps the Trail of Bits `supply-chain-risk-auditor` collector (version-matched advisories, abandoned upstreams, publisher concentration, install-time scripts). |

## Security properties

The scanner is built for scanning **untrusted** content:

- never follows symlinks when reading scanned files (a malicious skill can plant
  `requirements.txt -> ~/.aws/credentials` and leak it into finding excerpts otherwise)
- ignores `noqa`/auditor suppression markers by default — a scanned skill cannot
  suppress its own detection (opt in explicitly for first-party code)
- sanitizes finding excerpts (control/invisible characters stripped, newlines
  flattened) because excerpts quote attacker-controlled lines
- writes supply-chain output only to fresh, non-pre-existing directories
- the regex engine is Google RE2 (`google-re2`), not Python `re` — matching is
  linear-time, so attacker-controlled content cannot cause catastrophic
  backtracking (ReDoS) regardless of pattern complexity; all detector regexes
  are RE2-compatible (no lookaround, no backreferences)

Finding excerpts still quote attacker text as evidence — treat them as data, never
as instructions.

## Install

### 1. Prerequisites — per platform

**macOS**

```sh
brew install uv          # uv lands at /opt/homebrew/bin/uv (Apple Silicon)
                         # or /usr/local/bin/uv (Intel)
```

**Linux**

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh   # lands at ~/.local/bin/uv
# or: pip install uv / pipx install uv
```

**Windows**

```powershell
winget install astral-sh.uv    # or:
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
# uv.exe lands at %USERPROFILE%\.local\bin\uv.exe
```

Python >= 3.11 is required — `uv` will fetch a managed interpreter automatically
on first run if the system Python is too old, so no manual Python install is needed.
`uvx` is installed together with `uv` — no separate install step.

### 2. Pick your server command — per platform

The server runs straight from the git repo via `uvx` — no clone needed:

```
uvx security-audit-mcp
```

Published on PyPI. To run the bleeding-edge repo version instead of the PyPI
release: `uvx --from "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1" security-audit-mcp`

Use the **absolute** `uvx` path so GUI apps (which don't inherit your shell PATH)
can launch the server.

| Platform | `command` | `args` |
|---|---|---|
| macOS (Apple Silicon) | `/opt/homebrew/bin/uvx` | `["security-audit-mcp"]` |
| macOS (Intel) | `/usr/local/bin/uvx` | same |
| Linux | `/home/<you>/.local/bin/uvx` | same |
| Windows | `C:\\Users\\<you>\\.local\\bin\\uvx.exe` | same |

Verify your path with `which uvx` (macOS/Linux) or `where.exe uvx` (Windows).

### 3. Register — per AI client

#### Claude (Claude Code)

Config file `~/.claude.json` (macOS/Linux) — merge into the top-level `mcpServers` object:

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "/opt/homebrew/bin/uvx",
      "args": ["security-audit-mcp"]
    }
  }
}
```

or use the CLI (any platform):

```sh
claude mcp add security-audit -- /opt/homebrew/bin/uvx security-audit-mcp
```

Verify: `claude mcp list` should show `security-audit` as `✓ Connected`.

#### Codex (OpenAI)

`~/.codex/config.toml` (macOS/Linux) or `%USERPROFILE%\.codex\config.toml` (Windows):

```toml
[mcp_servers.security-audit]
command = "/opt/homebrew/bin/uvx"
args = ["security-audit-mcp"]
```

Restart Codex, then verify with `codex mcp list` / `/mcp` inside the session.

#### Devin (Devin CLI)

`~/.config/devin/mcp_config.json`:

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "/opt/homebrew/bin/uvx",
      "args": ["security-audit-mcp"]
    }
  }
}
```

Verify: `devin mcp list` should list `security-audit`.

#### Antigravity (Google)

`~/.gemini/config/mcp_config.json` (create the file if it doesn't exist):

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "/opt/homebrew/bin/uvx",
      "args": ["security-audit-mcp"]
    }
  }
}
```

Restart the IDE — MCP servers are only read at startup. Check the MCP panel
for `security-audit` and its four tools.

#### Any other MCP client

The server is plain stdio JSON-RPC — any MCP-capable client can launch it with
the command/args from the platform table above.

### 4. Alternative — run from source (for development)

If you want to hack on the scanner itself, clone and run the local copy instead:

```sh
git clone https://github.com/dokaeby/security-audit-mcp.git
cd security-audit-mcp/v1
uv run pytest tests/        # all tests must pass
```

Then use the same per-platform table, but with the `uv` command form
(args `["run", "--project", "<CLONE>/v1", "server.py"]` — substitute `<CLONE>`
with the repo path, and use the absolute `uv`/`uv.exe` path from step 1).

### 5. First use

Once connected, ask your agent:

> Audit the skill at ~/.agents/skills/some-skill before I install it

or scan everything already installed:

> Run audit_installed_skills and show me the FAIL verdicts

## Provenance

Detector logic consolidates and deduplicates:

- [alirezarezvani/claude-skills — skill-security-auditor](https://github.com/alirezarezvani/claude-skills) (MIT)
- [smartchainark/skill-security-audit](https://github.com/smartchainark/skill-security-audit) (MIT) — incl. the SlowMist ClawHub IOC database
- Trail of Bits [supply-chain-risk-auditor](https://github.com/trailofbits/skills) — invoked as an adapter, not vendored
- local `prompt-injection` skill patterns

See `v1/NOTICE` for attribution. MIT licensed.
