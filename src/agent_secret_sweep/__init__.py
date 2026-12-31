"""agent-secret-sweep: find and scrub secrets your AI coding agent saved.

Stdlib only, zero network. Findings never contain full secrets in any
serialised or printed form; masking is applied at detection time.
"""
from .redact import redact_text
from .rules import mask, shannon_entropy
from .scanner import Finding, ScanReport, scan_path, scan_project, scan_text

__version__ = "0.1.0"
__all__ = ["Finding", "ScanReport", "scan_path", "scan_project",
           "scan_text", "redact_text", "mask", "shannon_entropy",
           "__version__"]
