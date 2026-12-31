"""Safe in-place redaction. Never touches git history."""
from __future__ import annotations

import difflib
import json
from pathlib import Path

from .scanner import Finding, scan_text

ROTATE_GUIDANCE = (
    "Redaction is not remediation. Any secret that was committed, pushed, "
    "or shared must be ROTATED (revoked and reissued) — assume it is "
    "compromised. This tool never rewrites git history; use git-filter-repo "
    "or BFG if you must purge it, and rotate first regardless."
)


def placeholder_for(finding: Finding) -> str:
    return "${" + (finding.env_name or "REDACTED_SECRET") + "}"


def redact_text(text: str, findings: list[Finding] | None = None) -> tuple[str, list[Finding]]:
    """Replace secret spans with ${ENV_VAR} placeholders.

    Returns (new_text, findings_used). JSON input stays valid JSON because
    placeholders contain no characters that need escaping inside strings,
    and secrets outside strings are not valid JSON to begin with.
    """
    if findings is None:
        findings = scan_text(text)
    ordered = sorted(findings, key=lambda f: f._start, reverse=True)
    out = text
    for f in ordered:
        if text[f._start:f._end] != f._secret:
            continue  # stale span; refuse to guess
        out = out[:f._start] + placeholder_for(f) + out[f._end:]
    return out, findings


def masked_diff(old: str, new: str, label: str) -> str:
    """Unified diff with secrets masked on the '-' side."""
    old_lines = old.splitlines()
    # Mask any secret still present in old lines before diffing.
    for f in scan_text(old, label):
        old_lines = [ln.replace(f._secret, f.masked) if f._secret in ln else ln
                     for ln in old_lines]
    diff = difflib.unified_diff(old_lines, new.splitlines(),
                                fromfile=f"a/{label}", tofile=f"b/{label}",
                                lineterm="")
    return "\n".join(diff)


def fix_file(path: Path, label: str, write: bool = False,
             backup: bool = False) -> tuple[list[Finding], str]:
    """Redact one file. Returns (findings, masked_diff). Dry-run default."""
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = scan_text(text, label)
    if not findings:
        return [], ""
    new_text, _ = redact_text(text, findings)
    if label.endswith(".json"):
        json.loads(new_text)  # must stay valid; raises before any write
    diff = masked_diff(text, new_text, label)
    if write:
        if backup:
            Path(str(path) + ".bak").write_text(text, encoding="utf-8")
        path.write_text(new_text, encoding="utf-8")
    return findings, diff
