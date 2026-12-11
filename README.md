# security-audit-mcp

Unified security-audit MCP server for AI-agent skills/plugins and project dependencies.
Consolidates four overlapping security-audit skills into deterministic, agent-agnostic
MCP tools — one server, usable from Claude, Codex, Devin, Antigravity and any other
MCP-capable client.

## 한글 안내

AI 에이전트 스킬/플러그인과 프로젝트 의존성을 위한 통합 보안 감사 MCP 서버입니다.
중복되는 4개의 보안 감사 스킬을 하나의 결정론적 MCP 도구로 통합했습니다 — 서버 하나로
Claude, Codex, Devin, Antigravity 등 모든 MCP 클라이언트에서 사용할 수 있습니다.

### 도구

| 도구 | 용도 |
|---|---|
| `audit_skill(path, strict, honor_suppressions)` | 스킬/플러그인 설치 전 통합 감사 — 명령 주입, 자격증명 탈취, 유출 체인, 설치 훅, 숨겨진 문자(제로폭/bidi/유니코드 태그), 프롬프트 인젝션, base64 페이로드, 엔트로피, 지속성(persistence), IOC 매칭(SlowMist ClawHub), 타이포스쿼팅. PASS/WARN/FAIL 판정 + file:line 근거 |
| `scan_prompt_injection(path)` | 마크다운/텍스트의 프롬프트 인젝션·숨겨진 문자 전용 스캔 |
| `audit_installed_skills(dirs?)` | 설치된 전체 스킬 함대 스캔 |
| `supply_chain_audit(project_dir, output_dir?)` | 의존성 공급망 리포트 — Trail of Bits collector 래핑 |

### 보안 특성

스캐너는 **신뢰할 수 없는** 콘텐츠를 검사한다는 전제로 설계됐습니다.

- 스캔 대상 파일을 읽을 때 심링크를 절대 따라가지 않음 (악성 스킬의 `requirements.txt -> ~/.aws/credentials` 유출 방지)
- `noqa`/auditor 억제 마커 기본 무시 — 피검사 스킬이 스스로 탐지를 무력화할 수 없음
- finding excerpt는 공격자가 쓴 원문을 인용하므로 제어/보이지 않는 문자를 제거하고 개행을 평탄화
- supply-chain 출력은 항상 새로 만든 디렉터리에만 기록
- 정규식 엔진은 Python `re`가 아니라 Google RE2(`google-re2`) — 선형 시간 매칭이므로 스캔 대상인 공격자 제어 콘텐츠가 패턴 복잡도와 무관하게 치명적 백트래킹(ReDoS)을 유발할 수 없음. 모든 탐지 정규식은 RE2 호환(룩어라운드·백레퍼런스 없음)

excerpt는 여전히 공격자의 문장을 증거로 인용합니다 — 데이터로만 취급하고 지시문으로 실행하지 마세요.

### 설치 (한글 요약)

1. **uv 설치** — macOS: `brew install uv` / Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh` / Windows: `winget install astral-sh.uv` (`uvx`는 uv와 함께 설치됨)
2. **클라이언트 등록** — 클론 없이 `uvx`로 바로 실행. 아래 플랫폼 표의 절대 경로 커맨드를 각 AI 설정 파일에 추가 (상세는 영문 섹션):

| AI | 설정 파일 |
|---|---|
| Claude | `~/.claude.json`의 `mcpServers` 또는 `claude mcp add security-audit -- <uvx경로> --from "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1" security-audit-mcp` |
| Codex | `~/.codex/config.toml`에 `[mcp_servers.security-audit]` |
| Devin | `~/.config/devin/mcp_config.json` |
| Antigravity | `~/.gemini/config/mcp_config.json` (IDE 재시작 필요) |

공통 커맨드 형태: `<uvx 절대경로> --from "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1" security-audit-mcp` — 패키지가 `v1/` 하위 디렉터리에 있으므로 `#subdirectory=v1` 필수. GUI 앱은 PATH를 상속받지 못하므로 반드시 절대 경로 사용 (macOS Apple Silicon `/opt/homebrew/bin/uvx`, Intel `/usr/local/bin/uvx`, Linux `~/.local/bin/uvx`, Windows `%USERPROFILE%\.local\bin\uvx.exe`). PyPI에 공개되면 plain `uvx security-audit-mcp`로 짧아질 예정.

**대안 — 소스에서 실행(개발용)**: 스캐너 자체를 수정하려면 `git clone https://github.com/dokaeby/security-audit-mcp.git && cd security-audit-mcp/v1 && uv run pytest tests/` 후 `<uv 절대경로> run --project <클론>/v1 server.py` 형태로 등록.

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
uvx --from "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1" security-audit-mcp
```

(The `#subdirectory=v1` fragment is required because the package lives in the
`v1/` subdirectory of the repo. Once published to PyPI, this shortens to plain
`uvx security-audit-mcp`.)

Use the **absolute** `uvx` path so GUI apps (which don't inherit your shell PATH)
can launch the server.

| Platform | `command` | `args` |
|---|---|---|
| macOS (Apple Silicon) | `/opt/homebrew/bin/uvx` | `["--from", "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1", "security-audit-mcp"]` |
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
      "args": ["--from", "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1", "security-audit-mcp"]
    }
  }
}
```

or use the CLI (any platform):

```sh
claude mcp add security-audit -- /opt/homebrew/bin/uvx --from "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1" security-audit-mcp
```

Verify: `claude mcp list` should show `security-audit` as `✓ Connected`.

#### Codex (OpenAI)

`~/.codex/config.toml` (macOS/Linux) or `%USERPROFILE%\.codex\config.toml` (Windows):

```toml
[mcp_servers.security-audit]
command = "/opt/homebrew/bin/uvx"
args = ["--from", "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1", "security-audit-mcp"]
```

Restart Codex, then verify with `codex mcp list` / `/mcp` inside the session.

#### Devin (Devin CLI)

`~/.config/devin/mcp_config.json`:

```json
{
  "mcpServers": {
    "security-audit": {
      "command": "/opt/homebrew/bin/uvx",
      "args": ["--from", "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1", "security-audit-mcp"]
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
      "args": ["--from", "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1", "security-audit-mcp"]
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
