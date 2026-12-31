import json
import sys
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_secret_sweep import redact_text, scan_path, scan_project, scan_text
from agent_secret_sweep.cli import main
from agent_secret_sweep.gitaware import missing_ignore_patterns
from agent_secret_sweep.redact import fix_file

sys.path.insert(0, str(Path(__file__).parent.parent / "examples"))
from demo_fixture import FAKE_SECRETS, build_demo_project  # noqa: E402

# Synthetic password, assembled at runtime (see test_rules.py).
PW = "Hunter" + "2Pass99"


def write(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_demo_project_findings(tmp_path):
    report = scan_project(build_demo_project(tmp_path / 'demo'))
    rules = {f.rule_id for f in report.findings}
    assert {"env-password-assignment", "authorization-header",
            "openai-api-key", "connection-string-password",
            "sshpass-password", "github-token"} <= rules
    contexts = {f.context_type for f in report.findings}
    assert "allow-rule" in contexts and "mcp-env" in contexts


def test_demo_output_never_leaks(tmp_path, capsys):
    demo = build_demo_project(tmp_path / 'demo')
    assert main(["scan", str(demo)]) == 1
    out = capsys.readouterr().out
    for secret in FAKE_SECRETS:
        assert secret not in out


def test_json_path_reporting():
    text = json.dumps({"permissions": {"allow": ["Bash(PGPASSWORD=" + PW + " psql)"]},
                       "mcpServers": {"db": {"env": {"API_KEY": "AbCdEf" + "Gh1234567890IjKlMn"}}}})
    findings = scan_text(text, "settings.local.json")
    paths = {f.json_path for f in findings}
    assert "$.permissions.allow[0]" in paths
    assert "$.mcpServers.db.env.API_KEY" in paths
    by_path = {f.json_path: f for f in findings}
    assert by_path["$.permissions.allow[0]"].context_type == "allow-rule"
    assert by_path["$.mcpServers.db.env.API_KEY"].context_type == "mcp-env"


def test_redaction_preserves_json():
    text = json.dumps({"permissions": {"allow": [
        "Bash(PGPASSWORD=" + PW + " psql -h db)",
        'Bash(curl -H "Authorization: Bearer abc' + 'DEF1234567890xyz" https://x)']},
        "env": {"OPENAI_API_KEY": "sk-" + "proj-" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUv"}})
    new, findings = redact_text(text)
    parsed = json.loads(new)  # still valid
    assert PW not in new
    assert "${PGPASSWORD}" in new
    assert "${OPENAI_API_KEY}" in new
    assert parsed["permissions"]["allow"][0].startswith("Bash(PGPASSWORD=${PGPASSWORD}")


def test_fix_dry_run_and_write(tmp_path):
    f = write(tmp_path / ".claude" / "settings.local.json",
              '{"permissions":{"allow":["Bash(PGPASSWORD=' + PW + ' psql)"]}}')
    findings, diff = fix_file(f, "settings.local.json")
    assert findings and PW not in diff  # diff is masked
    assert PW in f.read_text()          # dry-run: untouched
    fix_file(f, "settings.local.json", write=True, backup=True)
    assert PW not in f.read_text()
    assert Path(str(f) + ".bak").exists()
    json.loads(f.read_text())


def test_cli_fix_gitignore(tmp_path, capsys):
    write(tmp_path / "AGENTS.md", "sshpass -p " + PW + " ssh h\n")
    assert main(["fix", str(tmp_path), "--write", "--gitignore"]) == 0
    out = capsys.readouterr().out
    assert PW not in out
    assert "ROTATED" in out
    gi = (tmp_path / ".gitignore").read_text()
    assert ".claude/settings.local.json" in gi and ".env" in gi
    assert PW not in (tmp_path / "AGENTS.md").read_text()


def test_cli_clean_exit_zero(tmp_path, capsys):
    write(tmp_path / "AGENTS.md", "Run `git status` before committing.\n")
    assert main(["scan", str(tmp_path)]) == 0
    assert "No secrets found" in capsys.readouterr().out


def test_cli_check_fail_on(tmp_path):
    write(tmp_path / ".env", "SOME_API_KEY=AbCdEf" + "Gh1234567890IjKlMn\n")
    assert main(["check", str(tmp_path), "--fail-on", "high"]) == 1
    assert main(["check", str(tmp_path), "--fail-on", "critical"]) == 0


def test_cli_json_output(tmp_path, capsys):
    write(tmp_path / ".mcp.json",
          '{"mcpServers":{"x":{"env":{"OPENAI_API_KEY":"sk-' + 'proj-' + 'AbCdEf' + 'Gh1234567890IjKlMnOpQrStUv"}}}}')
    assert main(["scan", str(tmp_path), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "agent-secret-sweep"
    assert data["findings"][0]["rule_id"] == "openai-api-key"
    assert "sk-" + "proj-" + "AbCd" not in json.dumps(data)


def test_cli_sarif_output(tmp_path, capsys):
    write(tmp_path / "AGENTS.md", "PGPASSWORD=" + PW + " psql\n")
    assert main(["scan", str(tmp_path), "--sarif"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "agent-secret-sweep"
    assert run["results"][0]["ruleId"] == "env-password-assignment"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_allowlist(tmp_path, capsys):
    write(tmp_path / "AGENTS.md", "PGPASSWORD=" + PW + " psql\n")
    report = scan_project(tmp_path)
    fp = report.findings[0].fingerprint
    allow = write(tmp_path / "allow.txt", f"# known synthetic\n{fp}\n")
    assert main(["scan", str(tmp_path), "--allowlist", str(allow)]) == 0


def test_discovery_skips_and_env(tmp_path):
    write(tmp_path / "node_modules" / "x.js", "PGPASSWORD=" + PW + " psql")
    write(tmp_path / ".venv" / "y.py", "PGPASSWORD=" + PW + " psql")
    write(tmp_path / ".env", "DB_PASSWORD=" + PW + "x\n")
    write(tmp_path / "big.txt", "x" * 3000)
    report = scan_project(tmp_path, max_bytes=2048)
    files = {f.file for f in report.findings}
    assert files == {".env"}


def test_explicit_file_path(tmp_path):
    f = write(tmp_path / "notes.txt", "sshpass -p " + PW + " ssh h")
    assert len(scan_path(f)) == 1


def test_gitignore_coverage(tmp_path):
    assert ".claude/settings.local.json" in missing_ignore_patterns(tmp_path)
    write(tmp_path / ".gitignore", ".claude/settings.local.json\nCLAUDE.local.md\n.env*\n!.env.example\n")
    assert missing_ignore_patterns(tmp_path) == []


@pytest.mark.skipif(shutil.which("git") is None, reason="git not available")
def test_tracked_detection_and_history(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True,
                       capture_output=True,
                       env={"PATH": "/usr/bin:/bin:/usr/local/bin",
                            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
                            "HOME": str(tmp_path)})
    git("init", "-q")
    write(tmp_path / ".claude" / "settings.local.json",
          '{"permissions":{"allow":["Bash(PGPASSWORD=' + PW + ' psql)"]}}')
    git("add", "-A")
    git("commit", "-qm", "oops")
    report = scan_project(tmp_path)
    assert report.findings[0].git_status == "tracked"
    assert any("TRACKED BY GIT" in w for w in report.warnings)
    # remove from tree; history scan still finds it
    (tmp_path / ".claude" / "settings.local.json").unlink()
    git("add", "-A")
    git("commit", "-qm", "remove")
    hist = scan_project(tmp_path, history_commits=5)
    assert any(f.context_type == "history" for f in hist.findings)
    assert all(PW not in f.masked for f in hist.findings)


@pytest.mark.skipif(shutil.which("git") is None, reason="git not available")
def test_hook_install(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)
    assert main(["hook", "install"]) == 0
    hook = tmp_path / ".git" / "hooks" / "pre-commit"
    assert "agent-secret-sweep check" in hook.read_text()
    assert main(["hook", "install"]) == 2          # refuses overwrite
    assert main(["hook", "install", "--force"]) == 0
