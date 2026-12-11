"""Adapter for the Trail of Bits supply-chain-risk-auditor scripts.

Does not reimplement the collector — locates the upstream scripts already installed
with the skill (any agent skills directory) and shells out with `uv run`, so upstream
updates propagate automatically. Scripts are stdlib-only Python.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SKILL_SUBPATH = os.path.join("supply-chain-risk-auditor", "scripts", "collect.py")

CANDIDATE_ROOTS = [
    "~/.agents/skills",
    "~/.claude/skills",
    "~/.config/devin/skills",
    "~/.codex/skills",
    "~/.gemini/antigravity/skills",
    "~/.gemini/skills",
]

# collect.py makes several HTTP requests per dependency; minutes-level runtime.
COLLECT_TIMEOUT_SEC = 900
RENDER_TIMEOUT_SEC = 60


def find_collector(roots: list[str] | None = None) -> str | None:
    for root in (roots or CANDIDATE_ROOTS):
        candidate = Path(root).expanduser() / SKILL_SUBPATH
        if candidate.is_file():
            return str(candidate)
    return None


def run_supply_chain_audit(project_dir: str, output_dir: str | None = None) -> dict:
    project = Path(project_dir).expanduser()
    if not project.is_dir():
        return {"status": "error", "error": f"project directory does not exist: {project}"}

    manifests = ["package.json", "pyproject.toml", "go.mod"] + [f"requirements{s}.txt" for s in ("", "-dev", ".dev")]
    if not any((project / m).exists() for m in manifests) and not list(project.glob("requirements*.txt")):
        return {
            "status": "error",
            "error": f"no supported manifest (package.json / pyproject.toml / requirements*.txt / go.mod) in {project}",
        }

    collector = find_collector()
    if collector is None:
        return {
            "status": "error",
            "error": "supply-chain-risk-auditor scripts not found in any agent skills directory "
                     f"(searched: {', '.join(CANDIDATE_ROOTS)})",
        }
    render = os.path.join(os.path.dirname(collector), "render.py")

    # Output must be a fresh, non-predictable or caller-approved directory: the project
    # being audited is untrusted and can pre-plant symlinks (findings.json -> ~/.zshrc)
    # that the collector's write_text() would follow, overwriting arbitrary victim files.
    if output_dir:
        out_dir = Path(output_dir).expanduser()
        try:
            out_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        except FileExistsError:
            return {"status": "error", "error": f"output_dir already exists — refusing to write into a pre-existing (possibly attacker-planted) directory: {out_dir}"}
    else:
        out_dir = Path(tempfile.mkdtemp(prefix="secaudit-supply-chain-"))
    findings_json = out_dir / "findings.json"
    report_md = out_dir / "report.md"

    try:
        collect = subprocess.run(
            ["uv", "run", collector, str(project), "--json", str(findings_json)],
            capture_output=True, text=True, timeout=COLLECT_TIMEOUT_SEC,
        )
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": f"collector timed out after {COLLECT_TIMEOUT_SEC}s — many dependencies or missing `gh` auth"}
    except FileNotFoundError:
        return {"status": "error", "error": "`uv` executable not found on PATH"}

    if collect.returncode != 0:
        # the collector refuses to report when it measured nothing — relay verbatim per upstream instructions
        return {
            "status": "error",
            "error": f"collector exited {collect.returncode}: {(collect.stderr or collect.stdout).strip()[:800]}",
        }

    try:
        render_proc = subprocess.run(
            ["uv", "run", render, str(findings_json), "--out", str(report_md)],
            capture_output=True, text=True, timeout=RENDER_TIMEOUT_SEC,
        )
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": "renderer timed out"}
    if render_proc.returncode != 0:
        return {"status": "error", "error": f"renderer exited {render_proc.returncode}: {(render_proc.stderr or render_proc.stdout).strip()[:800]}"}

    summary = {}
    try:
        data = json.loads(findings_json.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            summary = {"dependencies_assessed": len(data.get("dependencies", data.get("results", [])))}
    except (json.JSONDecodeError, OSError):
        pass

    return {
        "status": "ok",
        "report_path": str(report_md),
        "findings_json": str(findings_json),
        **summary,
        "note": "Read report.md for the deliverable. Figures are measured by the collector — quote them, do not estimate. "
                "Upgrade-path and replacement-candidate judgment is the agent's job, clearly separated from measured data.",
    }
