"""Scan the synthetic demo project and print masked findings.

The demo project is generated in a temp dir at runtime (its fake
secrets are assembled in code, never committed as literals).

Run: python examples/run_demo.py   (after `pip install -e .`)
"""
import tempfile
from pathlib import Path

from agent_secret_sweep import scan_project
from agent_secret_sweep.report import render_text

from demo_fixture import build_demo_project

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        demo = build_demo_project(Path(tmp) / "demo_project")
        report = scan_project(demo)
        print(render_text(report))
        print(f"\n({len(report.findings)} synthetic findings; "
              "secrets shown masked)")
