"""Discovery + scanning. Stdlib only, zero network, read-only."""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import gitaware
from .rules import RULES, SEVERITY_ORDER, is_placeholder, mask, shannon_entropy

# Files AI coding agents write that are known to accumulate secrets.
KNOWN_AGENT_FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "GEMINI.md",
    ".mcp.json",
    ".cursor/mcp.json",
    ".cursorrules",
    ".codex/config.toml",
    ".vscode/mcp.json",
    ".vscode/settings.json",
    "claude_desktop_config.json",
    ".continue/config.json",
    ".aider.conf.yml",
]
KNOWN_AGENT_GLOBS = [".cursor/rules/*", ".claude/projects/**/*.jsonl"]
HOME_AGENT_FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude.json",
    ".codex/config.toml",
    ".cursor/mcp.json",
    ".config/claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
]
# Local-only files that must never be committed.
LOCAL_ONLY_PATTERNS = [
    ".claude/settings.local.json",
    "CLAUDE.local.md",
    ".env",
    ".env.*",
    "!.env.example",
]
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
             ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
             ".next", "target", ".idea"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
                   ".zip", ".gz", ".tar", ".whl", ".so", ".dll", ".exe",
                   ".bin", ".pyc", ".mp3", ".mp4", ".woff", ".woff2", ".ttf"}
DEFAULT_MAX_BYTES = 2 * 1024 * 1024


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    masked: str
    context_type: str = "file"  # allow-rule | mcp-env | header | command | env-file | file
    json_path: str | None = None
    git_status: str = "unknown"  # tracked | untracked | ignored | no-git | unknown
    env_name: str = "REDACTED_SECRET"
    # internal: exact span for redaction; never serialised or printed
    _secret: str = field(default="", repr=False)
    _start: int = field(default=0, repr=False)
    _end: int = field(default=0, repr=False)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}:{self._secret}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "file": self.file, "line": self.line, "rule_id": self.rule_id,
            "severity": self.severity, "masked": self.masked,
            "context_type": self.context_type, "json_path": self.json_path,
            "git_status": self.git_status, "fingerprint": self.fingerprint,
        }


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files_scanned: int = 0
    root: str = ""

    def at_or_above(self, severity: str) -> list[Finding]:
        floor = SEVERITY_ORDER[severity]
        return [f for f in self.findings if SEVERITY_ORDER[f.severity] >= floor]


def _env_name_for(rule, match) -> str:
    name = match.groupdict().get("name") if match else None
    if name:
        return re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_") or rule.env_name
    return rule.env_name or "REDACTED_SECRET"


def _context_for(line_text: str, json_path: str | None, file_name: str) -> str:
    if json_path:
        if "permissions.allow" in json_path:
            return "allow-rule"
        if ".env" in json_path or json_path.endswith(".env"):
            return "mcp-env"
        if "headers" in json_path.lower():
            return "header"
    if file_name.startswith(".env"):
        return "env-file"
    if re.search(r"\b(curl|sshpass|mysql|mariadb|psql|mongosh?|redis-cli|PGPASSWORD|MYSQL_PWD)\b", line_text):
        return "command"
    return "file"


def _json_string_paths(data, prefix="$"):
    """Yield (json_path, string_value) for every string in parsed JSON."""
    if isinstance(data, dict):
        for k, v in data.items():
            yield from _json_string_paths(v, f"{prefix}.{k}")
    elif isinstance(data, list):
        for i, v in enumerate(data):
            yield from _json_string_paths(v, f"{prefix}[{i}]")
    elif isinstance(data, str):
        yield prefix, data


def scan_text(text: str, file_label: str = "<text>") -> list[Finding]:
    """Scan one text blob. Findings carry masked previews only."""
    findings: list[Finding] = []
    taken: list[tuple[int, int]] = []  # spans already claimed by a rule

    def overlaps(s: int, e: int) -> bool:
        return any(s < te and e > ts for ts, te in taken)

    def line_of(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    def line_text(pos: int) -> str:
        start = text.rfind("\n", 0, pos) + 1
        end = text.find("\n", pos)
        return text[start: end if end != -1 else len(text)]

    # JSON awareness: map secret substring -> json path (best effort).
    json_paths: list[tuple[str, str]] = []
    if file_label.endswith((".json", ".jsonl")) or text.lstrip().startswith("{"):
        try:
            json_paths = list(_json_string_paths(json.loads(text)))
        except (ValueError, RecursionError):
            json_paths = []

    def json_path_for(secret: str) -> str | None:
        for path, value in json_paths:
            if secret and secret in value:
                return path
        return None

    # Private-key blocks span lines; claim the whole block for redaction.
    for m in re.finditer(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        r"(?:.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)?",
        text, re.DOTALL,
    ):
        taken.append((m.start(), m.end()))
        findings.append(Finding(
            file=file_label, line=line_of(m.start()), rule_id="private-key",
            severity="critical", masked="-----BEGIN … PRIVATE KEY-----",
            context_type="file", env_name="PRIVATE_KEY",
            _secret=m.group(0), _start=m.start(), _end=m.end()))

    for rule in RULES:
        if rule.id == "private-key":
            continue
        for m in rule.pattern.finditer(text):
            groups = m.groupdict()
            secret = next((groups[k] for k in ("secret", "secret2", "secret3")
                           if groups.get(k)), None)
            if not secret:
                continue
            secret = secret.rstrip(".,;")
            if is_placeholder(secret):
                continue
            if rule.min_entropy and shannon_entropy(secret) < rule.min_entropy:
                continue
            # Generic assignments need some signal of randomness or length.
            if rule.id in ("env-secret-assignment", "config-secret-assignment"):
                if len(secret) < 12 and not re.search(r"\d", secret):
                    continue
            start = m.start(m.lastgroup) if False else text.find(secret, m.start(), m.end())
            if start == -1:
                continue
            end = start + len(secret)
            if overlaps(start, end):
                continue
            taken.append((start, end))
            severity = rule.severity
            lt = line_text(start)
            if rule.id == "jwt" and "service_role" in lt.lower():
                severity = "critical"
            jp = json_path_for(secret)
            findings.append(Finding(
                file=file_label, line=line_of(start), rule_id=rule.id,
                severity=severity, masked=mask(secret),
                context_type=_context_for(lt, jp, Path(file_label).name),
                json_path=jp, env_name=_env_name_for(rule, m),
                _secret=secret, _start=start, _end=end))
    findings.sort(key=lambda f: (f.file, f.line, f._start))
    return findings


def _is_scannable(path: Path, max_bytes: int) -> bool:
    if path.suffix.lower() in BINARY_SUFFIXES:
        return False
    try:
        if path.stat().st_size > max_bytes:
            return False
        with path.open("rb") as fh:
            return b"\x00" not in fh.read(8192)
    except OSError:
        return False


def discover(root: Path, explicit: list[Path] | None = None,
             include_home: bool = False,
             max_bytes: int = DEFAULT_MAX_BYTES) -> list[Path]:
    """Collect files to scan: explicit paths, else walk root (+ home dirs)."""
    found: dict[Path, None] = {}

    def add(p: Path) -> None:
        try:
            rp = p.resolve()
        except OSError:
            return
        if rp.is_file() and _is_scannable(rp, max_bytes):
            found.setdefault(rp)

    def walk(base: Path) -> None:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
            for name in filenames:
                add(Path(dirpath) / name)

    if explicit:
        for p in explicit:
            if p.is_dir():
                walk(p)
            else:
                add(p)
    else:
        walk(root)
        # Known agent files even if a walk filter would miss them.
        for rel in KNOWN_AGENT_FILES:
            add(root / rel)
        for pat in KNOWN_AGENT_GLOBS:
            for p in root.glob(pat):
                add(p)
    if include_home:
        home = Path.home()
        for rel in HOME_AGENT_FILES:
            add(home / rel)
        for p in (home / ".claude" / "projects").glob("**/*.jsonl"):
            add(p)
    return sorted(found)


def scan_project(root: str | Path = ".", explicit: list[str | Path] | None = None,
                 include_home: bool = False,
                 max_bytes: int = DEFAULT_MAX_BYTES,
                 history_commits: int = 0,
                 allowlist: set[str] | None = None) -> ScanReport:
    root_path = Path(root).resolve()
    report = ScanReport(root=str(root_path))
    explicit_paths = [Path(p) for p in explicit] if explicit else None
    files = discover(root_path, explicit_paths, include_home, max_bytes)
    tracked = gitaware.tracked_files(root_path)
    has_git = tracked is not None

    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        report.files_scanned += 1
        try:
            label = str(path.relative_to(root_path))
        except ValueError:
            label = str(path)
        status = gitaware.file_status(path, root_path, tracked)
        for f in scan_text(text, label):
            f.git_status = status
            report.findings.append(f)

    if history_commits > 0:
        report.findings.extend(
            gitaware.scan_history(root_path, history_commits, scan_text))

    if allowlist:
        report.findings = [f for f in report.findings
                           if f.fingerprint not in allowlist
                           and f.masked not in allowlist]

    if has_git and not explicit:
        report.warnings.extend(gitaware.gitignore_warnings(root_path, tracked))
    report.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
    return report


def scan_path(path: str | Path = ".", **kwargs) -> list[Finding]:
    """Library API: scan a file or directory, return masked findings."""
    p = Path(path)
    if p.is_file():
        return scan_project(p.parent, explicit=[p], **kwargs).findings
    return scan_project(p, **kwargs).findings
