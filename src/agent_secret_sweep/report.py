"""Text / JSON / SARIF reporting. Secrets are always masked."""
from __future__ import annotations

import json

from . import __version__
from .rules import RULES
from .scanner import ScanReport

_SEV_ICON = {"critical": "CRITICAL", "high": "HIGH    ", "medium": "MEDIUM  "}


def render_text(report: ScanReport) -> str:
    lines: list[str] = []
    if not report.findings:
        lines.append(f"No secrets found ({report.files_scanned} files scanned).")
    for f in report.findings:
        loc = f"{f.file}:{f.line}"
        extra = f"  [{f.context_type}]"
        if f.json_path:
            extra += f"  {f.json_path}"
        if f.git_status == "tracked":
            extra += "  ⚠ TRACKED BY GIT"
        lines.append(f"{_SEV_ICON[f.severity]} {loc}  {f.rule_id}  {f.masked}{extra}")
    for w in report.warnings:
        lines.append(f"WARNING  {w}")
    if report.findings:
        counts = {s: sum(1 for f in report.findings if f.severity == s)
                  for s in ("critical", "high", "medium")}
        lines.append("")
        lines.append(
            f"{len(report.findings)} finding(s): {counts['critical']} critical, "
            f"{counts['high']} high, {counts['medium']} medium "
            f"({report.files_scanned} files scanned).")
        lines.append("Rotate any exposed secret — redaction alone is not remediation.")
    return "\n".join(lines)


def render_json(report: ScanReport) -> str:
    return json.dumps({
        "tool": "agent-secret-sweep", "version": __version__,
        "root": report.root, "files_scanned": report.files_scanned,
        "findings": [f.to_dict() for f in report.findings],
        "warnings": report.warnings,
    }, indent=2)


def render_sarif(report: ScanReport) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning"}
    rules = [{"id": r.id, "name": r.id.replace("-", "_"),
              "shortDescription": {"text": r.description},
              "fullDescription": {"text": r.description},
              "defaultConfiguration": {"level": level[r.severity]}}
             for r in RULES]
    results = [{
        "ruleId": f.rule_id, "level": level[f.severity],
        "message": {"text": f"Possible secret ({f.rule_id}) in {f.context_type} "
                            f"context: {f.masked}. Rotate it if real."},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.file},
            "region": {"startLine": max(f.line, 1)}}}],
        "partialFingerprints": {"agentSecretSweep/v1": f.fingerprint},
    } for f in report.findings]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "agent-secret-sweep", "version": __version__,
            "informationUri": "https://github.com/OsamehCode/agent-secret-sweep",
            "rules": rules}}, "results": results}],
    }, indent=2)
