"""Build the synthetic demo project at runtime.

The fake secrets are assembled by string concatenation so that no
secret-shaped literal ever appears in a committed file (GitHub secret
scanning would otherwise reject the push). All values are synthetic
and invalid; they exist only so the scanner has something to find.
"""
import json
from pathlib import Path

_PG_PASSWORD = "Sweep" + "DemoPass42"
_BEARER = "sweepDemo" + "Token9f8e7d6c5b4a3210"
_OPENAI_KEY = "sk-" + "proj-" + "SweepDemo" + "0123456789abcdefghijKLMNOP"
_DB_PASSWORD = "Sweep" + "DemoDbPass99"
_SSH_PASSWORD = "Sweep" + "DemoSshPass7"
_GITHUB_TOKEN = "ghp_" + "SweepDemo" + "0123456789abcdefghijKLMNOPQR"

FAKE_SECRETS = [_PG_PASSWORD, _BEARER, _OPENAI_KEY,
                _DB_PASSWORD, _SSH_PASSWORD, _GITHUB_TOKEN]


def build_demo_project(root):
    """Write the demo project under *root* and return its Path."""
    root = Path(root)
    (root / ".claude").mkdir(parents=True, exist_ok=True)
    settings = {"permissions": {"allow": [
        f"Bash(PGPASSWORD={_PG_PASSWORD} psql -h db.internal -U app)",
        'Bash(curl -s -H "Authorization: Bearer ' + _BEARER
        + '" https://api.internal.example.net/v1/status)',
        "Bash(git status)",
        "Bash(npm run build)",
    ]}}
    (root / ".claude" / "settings.local.json").write_text(
        json.dumps(settings, separators=(",", ":")) + "\n")
    mcp = {"mcpServers": {"demo-db": {
        "command": "demo-mcp-server",
        "env": {
            "DATABASE_URL": ("postgres://app:" + _DB_PASSWORD
                             + "@db.internal:5432/app"),
            "OPENAI_API_KEY": _OPENAI_KEY,
        }}}}
    (root / ".mcp.json").write_text(
        json.dumps(mcp, separators=(",", ":")) + "\n")
    (root / "AGENTS.md").write_text(
        "# Demo project (synthetic)\n\n"
        "All secrets in this demo are **synthetic and invalid** — they exist "
        "only so\n`agent-secret-sweep` has something to find. "
        "Never copy this pattern.\n\n"
        f"Deploy note the agent saved: `sshpass -p {_SSH_PASSWORD} "
        "ssh deploy@host`\n"
        f"and the CI token is `{_GITHUB_TOKEN}`.\n")
    return root
