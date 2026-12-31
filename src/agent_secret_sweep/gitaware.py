"""Git awareness via the git CLI (subprocess). Degrades gracefully."""
from __future__ import annotations

import fnmatch
import subprocess
from pathlib import Path

AGENT_HISTORY_PATHSPECS = [
    ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
    ".cursor/mcp.json", ".vscode/mcp.json", "claude_desktop_config.json",
    ".continue/config.json", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md",
    ".env", ".env.*",
]
LOCAL_ONLY = [".claude/settings.local.json", "CLAUDE.local.md", ".env"]


def _git(root: Path, *args: str, timeout: int = 30) -> str | None:
    try:
        proc = subprocess.run(["git", "-C", str(root), *args],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


def repo_root(root: Path) -> Path | None:
    out = _git(root, "rev-parse", "--show-toplevel")
    return Path(out.strip()) if out and out.strip() else None


def tracked_files(root: Path) -> set[str] | None:
    """Set of tracked paths relative to repo root, or None if not a repo."""
    top = repo_root(root)
    if top is None:
        return None
    out = _git(top, "ls-files")
    if out is None:
        return None
    return {line.strip() for line in out.splitlines() if line.strip()}


def file_status(path: Path, root: Path, tracked: set[str] | None) -> str:
    if tracked is None:
        return "no-git"
    top = repo_root(root)
    if top is None:
        return "no-git"
    try:
        rel = str(path.resolve().relative_to(top.resolve()))
    except ValueError:
        return "unknown"
    if rel in tracked:
        return "tracked"
    out = _git(top, "check-ignore", "-q", rel)
    # check-ignore exits 0 when ignored; _git returns stdout ("") on success
    return "ignored" if out is not None else "untracked"


def _pattern_covers(pattern: str, target: str) -> bool:
    pat = pattern.strip().lstrip("/")
    if not pat or pat.startswith("#") or pat.startswith("!"):
        return False
    name = Path(target).name
    return (fnmatch.fnmatch(target, pat) or fnmatch.fnmatch(name, pat)
            or fnmatch.fnmatch(target, pat.rstrip("/") + "/*")
            or target.startswith(pat.rstrip("/") + "/"))


def gitignore_patterns(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.is_file():
        top = repo_root(root)
        if top is not None:
            gi = top / ".gitignore"
    if not gi.is_file():
        return []
    try:
        return [ln.strip() for ln in gi.read_text(errors="replace").splitlines()]
    except OSError:
        return []


def missing_ignore_patterns(root: Path) -> list[str]:
    from .scanner import LOCAL_ONLY_PATTERNS
    patterns = gitignore_patterns(root)
    missing = []
    for want in LOCAL_ONLY_PATTERNS:
        if want.startswith("!"):
            if want not in patterns:
                missing.append(want)
        elif not any(_pattern_covers(p, want) for p in patterns):
            missing.append(want)
    return missing


def gitignore_warnings(root: Path, tracked: set[str] | None) -> list[str]:
    warnings: list[str] = []
    if tracked:
        for rel in sorted(tracked):
            name = Path(rel).name
            if rel in LOCAL_ONLY or (name.startswith(".env")
                                     and name != ".env.example"):
                warnings.append(
                    f"TRACKED BY GIT: {rel} is committed — if it ever held a "
                    f"secret, rotate it; removing the file does not clean history.")
    for pat in missing_ignore_patterns(root):
        if not pat.startswith("!"):
            warnings.append(f"NOT IGNORED: .gitignore has no pattern covering {pat}")
    return warnings


def scan_history(root: Path, max_commits: int, scan_text_fn) -> list:
    """Scan `git log -p` for agent files only, bounded to max_commits."""
    top = repo_root(root)
    if top is None or max_commits <= 0:
        return []
    out = _git(top, "log", "-p", f"-n{max_commits}", "--no-color",
               "--", *AGENT_HISTORY_PATHSPECS, timeout=120)
    if not out:
        return []
    findings = []
    commit = "unknown"
    current_file = "git-history"
    for line in out.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:12]
        elif line.startswith("+++ b/"):
            current_file = line[6:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            for f in scan_text_fn(line[1:], f"git-history:{current_file}@{commit}"):
                f.git_status = "tracked"
                f.context_type = "history"
                findings.append(f)
    return findings
