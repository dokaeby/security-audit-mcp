# security-audit-mcp

[![English](https://img.shields.io/badge/lang-English-blue)](README.md) [![한국어](https://img.shields.io/badge/lang-한국어-red)](README.ko.md)

AI 에이전트 스킬/플러그인과 프로젝트 의존성을 위한 통합 보안 감사 MCP 서버입니다.
중복되는 4개의 보안 감사 스킬을 하나의 결정론적 MCP 도구로 통합했습니다 — 서버 하나로
Claude, Codex, Devin, Antigravity 등 모든 MCP 클라이언트에서 사용할 수 있습니다.

## 구조

- `v1/` — Python 구현 (현행). stdio 전송, Python >= 3.11, 의존성 `mcp` + `google-re2`.

## 도구

| 도구 | 용도 |
|---|---|
| `audit_skill(path, strict, honor_suppressions)` | 스킬/플러그인 설치 전 통합 감사 — 명령 주입, 자격증명 탈취, 유출 체인, 설치 훅, 숨겨진 문자(제로폭/bidi Trojan-Source/유니코드 태그 ASCII 스머글링), 프롬프트 인젝션, base64 페이로드, 엔트로피, 지속성(persistence), IOC 매칭(SlowMist ClawHub 위협 인텔), 타이포스쿼팅, 구조 이상. PASS/WARN/FAIL 판정 + file:line findings |
| `scan_prompt_injection(path)` | 마크다운/텍스트의 프롬프트 인젝션·숨겨진 문자 패턴 전용 스캔 |
| `audit_installed_skills(dirs?)` | 에이전트 스킬 디렉터리에 설치된 전체 스킬 함대 스캔 |
| `supply_chain_audit(project_dir, output_dir?)` | 의존성 공급망 리포트 — Trail of Bits `supply-chain-risk-auditor` collector 래핑 (버전 매칭 advisory, 방치/아카이브된 upstream, 배포자 집중도, 설치 시 스크립트 실행) |

## 보안 특성

스캐너는 **신뢰할 수 없는** 콘텐츠를 검사한다는 전제로 설계됐습니다.

- 스캔 대상 파일을 읽을 때 심링크를 절대 따라가지 않음 — 악성 스킬이 `requirements.txt -> ~/.aws/credentials` 같은 링크를 심어 finding excerpt로 유출하는 경로 차단
- `noqa`/auditor 억제 마커 기본 무시 — 피검사 스킬이 스스로 탐지를 무력화할 수 없음 (1st-party 코드는 명시적으로 opt-in)
- finding excerpt는 공격자가 쓴 원문을 인용하므로 제어/보이지 않는 문자를 제거하고 개행을 평탄화
- supply-chain 출력은 항상 새로 만든, 사전에 존재하지 않던 디렉터리에만 기록
- 정규식 엔진은 Python `re`가 아니라 Google RE2(`google-re2`) — 선형 시간 매칭이라 공격자 제어 콘텐츠가 패턴 복잡도와 무관하게 치명적 백트래킹(ReDoS)을 유발할 수 없음. 모든 탐지 정규식은 RE2 호환(룩어라운드·백레퍼런스 없음)

excerpt는 여전히 공격자의 문장을 증거로 인용합니다 — 데이터로만 취급하고 지시문으로 실행하지 마세요.

## 설치

### 1. 사전 준비 — 플랫폼별

**macOS**

```sh
brew install uv          # /opt/homebrew/bin/uv (Apple Silicon)
                         # 또는 /usr/local/bin/uv (Intel)
```

**Linux**

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh   # ~/.local/bin/uv
# 또는: pip install uv / pipx install uv
```

**Windows**

```powershell
winget install astral-sh.uv    # 또는:
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
# uv.exe는 %USERPROFILE%\.local\bin\uv.exe
```

Python >= 3.11 필요 — 시스템 Python이 오래됐으면 `uv`가 첫 실행 때 관리형 인터프리터를
자동으로 받으므로 별도 Python 설치는 필요 없습니다. `uvx`는 uv와 함께 설치됩니다.

### 2. 서버 커맨드 선택 — 플랫폼별

PyPI에 공개되어 클론 없이 바로 실행됩니다:

```
uvx security-audit-mcp
```

PyPI 릴리스 대신 레포 최신 버전을 쓰려면:
`uvx --from "git+https://github.com/dokaeby/security-audit-mcp#subdirectory=v1" security-audit-mcp`

GUI 앱은 셸 PATH를 상속받지 못하므로 **절대 경로**를 사용하세요.

| 플랫폼 | `command` | `args` |
|---|---|---|
| macOS (Apple Silicon) | `/opt/homebrew/bin/uvx` | `["security-audit-mcp"]` |
| macOS (Intel) | `/usr/local/bin/uvx` | 동일 |
| Linux | `/home/<you>/.local/bin/uvx` | 동일 |
| Windows | `C:\\Users\\<you>\\.local\\bin\\uvx.exe` | 동일 |

경로 확인: `which uvx` (macOS/Linux) 또는 `where.exe uvx` (Windows).

### 3. 등록 — AI 클라이언트별

#### Claude (Claude Code)

`~/.claude.json` (macOS/Linux) — 최상위 `mcpServers` 객체에 병합:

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

또는 CLI (모든 플랫폼):

```sh
claude mcp add security-audit -- /opt/homebrew/bin/uvx security-audit-mcp
```

검증: `claude mcp list`에 `security-audit`이 `✓ Connected`로 표시되어야 합니다.

#### Codex (OpenAI)

`~/.codex/config.toml` (macOS/Linux) 또는 `%USERPROFILE%\.codex\config.toml` (Windows):

```toml
[mcp_servers.security-audit]
command = "/opt/homebrew/bin/uvx"
args = ["security-audit-mcp"]
```

Codex 재시작 후 `codex mcp list` / 세션 내 `/mcp`로 확인.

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

검증: `devin mcp list`에 `security-audit`이 보여야 합니다.

#### Antigravity (Google)

`~/.gemini/config/mcp_config.json` (파일이 없으면 생성):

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

IDE 재시작 — MCP 서버는 시작할 때만 읽습니다. MCP 패널에서 `security-audit`과
4개 툴을 확인하세요.

#### 기타 MCP 클라이언트

표준 stdio JSON-RPC입니다 — 위 플랫폼 표의 command/args로 어떤 MCP 클라이언트든 실행할 수 있습니다.

### 4. 대안 — 소스에서 실행 (개발용)

스캐너 자체를 수정하려면 로컬 복사본으로 실행:

```sh
git clone https://github.com/dokaeby/security-audit-mcp.git
cd security-audit-mcp/v1
uv run pytest tests/        # 모든 테스트 통과 확인
```

이후 같은 플랫폼 표를 쓰되 `uv` 커맨드 형태로 등록
(args `["run", "--project", "<클론>/v1", "server.py"]` — `<클론>`은 레포 경로,
1단계의 절대 `uv`/`uv.exe` 경로 사용).

### 5. 첫 사용

연결되면 에이전트에게:

> 설치 전에 ~/.agents/skills/some-skill 스킬을 감사해줘

또는 설치된 전체 스킬 스캔:

> audit_installed_skills를 실행하고 FAIL 판정을 보여줘

## 출처

탐지 로직은 다음을 통합·중복 제거했습니다:

- [alirezarezvani/claude-skills — skill-security-auditor](https://github.com/alirezarezvani/claude-skills) (MIT)
- [smartchainark/skill-security-audit](https://github.com/smartchainark/skill-security-audit) (MIT) — SlowMist ClawHub IOC 데이터베이스 포함
- Trail of Bits [supply-chain-risk-auditor](https://github.com/trailofbits/skills) — 벤딩 없이 어댑터로 호출
- 로컬 `prompt-injection` 스킬 패턴

저작권 표기는 `v1/NOTICE` 참조. MIT 라이선스.
