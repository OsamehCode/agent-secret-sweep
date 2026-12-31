"""CLI: scan (default) / fix / check / hook.

Exit codes: 0 = clean (or fix dry-run/write completed),
1 = findings at/above --fail-on, 2 = usage or runtime error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, gitaware
from .redact import ROTATE_GUIDANCE, fix_file
from .report import render_json, render_sarif, render_text
from .scanner import LOCAL_ONLY_PATTERNS, discover, scan_project

HOOK_SCRIPT = """#!/bin/sh
# Installed by `agent-secret-sweep hook install`. Remove this file to uninstall.
exec agent-secret-sweep check --fail-on high .
"""


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="*", help="files/dirs to scan (default: .)")
    p.add_argument("--home", action="store_true",
                   help="also scan home agent config dirs (~/.claude, ~/.codex, ...)")
    p.add_argument("--max-size-mb", type=float, default=2.0,
                   help="skip files larger than this (default 2)")
    p.add_argument("--allowlist", type=Path,
                   help="file of finding fingerprints/masked values to ignore, one per line")


def _load_allowlist(path: Path | None) -> set[str]:
    if not path:
        return set()
    return {ln.strip() for ln in path.read_text(errors="replace").splitlines()
            if ln.strip() and not ln.strip().startswith("#")}


def _scan_args(args) -> dict:
    paths = args.paths or ["."]
    root = paths[0] if len(paths) == 1 and Path(paths[0]).is_dir() else "."
    explicit = None if (len(paths) == 1 and Path(paths[0]).is_dir()) else paths
    return dict(root=root, explicit=explicit, include_home=args.home,
                max_bytes=int(args.max_size_mb * 1024 * 1024),
                allowlist=_load_allowlist(args.allowlist))


def _render(report, fmt: str) -> str:
    return {"text": render_text, "json": render_json,
            "sarif": render_sarif}[fmt](report)


def cmd_scan(args) -> int:
    report = scan_project(history_commits=args.history, **_scan_args(args))
    print(_render(report, args.format))
    return 1 if report.at_or_above(args.fail_on) else 0


def cmd_check(args) -> int:
    """CI mode: same as scan, terse by default."""
    return cmd_scan(args)


def cmd_fix(args) -> int:
    paths = args.paths or ["."]
    root = Path(paths[0]).resolve() if len(paths) == 1 else Path.cwd()
    explicit = None if (len(paths) == 1 and Path(paths[0]).is_dir()) else [Path(p) for p in paths]
    files = discover(root if explicit is None else Path.cwd(), explicit,
                     args.home, int(args.max_size_mb * 1024 * 1024))
    total = 0
    for path in files:
        try:
            label = str(path.relative_to(root)) if explicit is None else str(path)
        except ValueError:
            label = str(path)
        try:
            findings, diff = fix_file(path, label, write=args.write,
                                      backup=args.backup)
        except (OSError, ValueError) as exc:
            print(f"error: {label}: {exc}", file=sys.stderr)
            return 2
        if findings:
            total += len(findings)
            print(diff)
            print(f"# {label}: {len(findings)} secret(s) "
                  f"{'redacted' if args.write else 'would be redacted (dry-run)'}")
    if args.gitignore:
        gi_root = root if root.is_dir() else Path.cwd()
        missing = gitaware.missing_ignore_patterns(gi_root)
        if missing:
            block = "\n# AI agent local files (agent-secret-sweep)\n" + \
                    "\n".join(missing) + "\n"
            if args.write:
                with (gi_root / ".gitignore").open("a", encoding="utf-8") as fh:
                    fh.write(block)
                print(f"# .gitignore: appended {len(missing)} pattern(s)")
            else:
                print(f"# .gitignore: would append:{block} (dry-run)")
        else:
            print("# .gitignore: already covers agent local files")
    if total == 0:
        print("No secrets found; nothing to fix.")
    else:
        print()
        print(ROTATE_GUIDANCE)
        if not args.write:
            print("Dry-run only. Re-run with --write to apply.")
    return 0


def cmd_hook(args) -> int:
    if args.hook_action != "install":
        print("usage: agent-secret-sweep hook install [--force]", file=sys.stderr)
        return 2
    # Locate .git by walking up (no git subprocess needed; also handles
    # worktrees where .git is a file pointing at the real git dir).
    git_dir = None
    for parent in [Path.cwd(), *Path.cwd().parents]:
        candidate = parent / ".git"
        if candidate.is_dir():
            git_dir = candidate
            break
        if candidate.is_file():
            for line in candidate.read_text(errors="replace").splitlines():
                if line.startswith("gitdir:"):
                    git_dir = Path(line.split(":", 1)[1].strip())
                    if not git_dir.is_absolute():
                        git_dir = (parent / git_dir).resolve()
            break
    if git_dir is None:
        print("error: not inside a git repository", file=sys.stderr)
        return 2
    hook = git_dir / "hooks" / "pre-commit"
    if hook.exists() and not args.force:
        print(f"error: {hook} already exists (use --force to overwrite)",
              file=sys.stderr)
        return 2
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK_SCRIPT, encoding="utf-8")
    hook.chmod(0o755)
    print(f"Installed pre-commit hook: {hook}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-secret-sweep",
        description="Find and scrub the secrets your AI coding agent saved to disk.")
    parser.add_argument("--version", action="version",
                        version=f"agent-secret-sweep {__version__}")
    sub = parser.add_subparsers(dest="command")

    for name, help_text in (("scan", "scan for secrets (default)"),
                            ("check", "CI mode: exit 1 on findings")):
        p = sub.add_parser(name, help=help_text)
        _common(p)
        p.add_argument("--format", choices=("text", "json", "sarif"),
                       default="text")
        p.add_argument("--json", action="store_true", help="shortcut for --format json")
        p.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
        p.add_argument("--fail-on", choices=("critical", "high", "medium"),
                       default="medium")
        p.add_argument("--history", type=int, default=0, metavar="N",
                       help="also scan last N commits of agent files (git log -p)")

    p = sub.add_parser("fix", help="redact secrets in place (dry-run by default)")
    _common(p)
    p.add_argument("--write", action="store_true", help="apply changes")
    p.add_argument("--backup", action="store_true", help="write .bak files first")
    p.add_argument("--gitignore", action="store_true",
                   help="append missing agent-local patterns to .gitignore")

    p = sub.add_parser("hook", help="git hook helpers")
    p.add_argument("hook_action", choices=("install",))
    p.add_argument("--force", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("scan", "fix", "check", "hook",
                                    "-h", "--help", "--version"):
        argv = ["scan", *argv]
    args = build_parser().parse_args(argv)
    if getattr(args, "json", False):
        args.format = "json"
    if getattr(args, "sarif", False):
        args.format = "sarif"
    handler = {"scan": cmd_scan, "check": cmd_check,
               "fix": cmd_fix, "hook": cmd_hook}[args.command]
    try:
        return handler(args)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
