<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:000000,100:1a1a1a&height=200&section=header&text=agent-secret-sweep&fontSize=52&fontColor=ffffff&animation=fadeIn&fontAlignY=36&desc=Find%20and%20scrub%20the%20secrets%20your%20AI%20coding%20agent%20saved%20to%20disk&descSize=15&descAlignY=56" alt="agent-secret-sweep" width="100%"/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=17&pause=1000&color=D4D4D4&center=true&vCenter=true&width=780&lines=%22Yes%2C+and+don%27t+ask+again%22+saves+the+whole+command;Password+included.+Verbatim.;Agent-aware+detection+%2B+safe+in-place+redaction;Standard+library+only+%E2%80%94+zero+dependencies%2C+zero+network" alt="Typing animation"/>

<br/>

![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-000000?style=for-the-badge&logo=python&logoColor=D4D4D4)
![License](https://img.shields.io/badge/License-MIT-1a1a1a?style=for-the-badge&logoColor=D4D4D4)
![Dependencies](https://img.shields.io/badge/Dependencies-none%20(stdlib%20only)-000000?style=for-the-badge&logoColor=D4D4D4)
![Network](https://img.shields.io/badge/Network-zero-1a1a1a?style=for-the-badge&logoColor=D4D4D4)
![Output](https://img.shields.io/badge/Output-text%20%7C%20JSON%20%7C%20SARIF-000000?style=for-the-badge&logoColor=D4D4D4)

</div>

---

## The problem

When Claude Code asks *"run this command?"* and you answer **"Yes, and
don't ask again"**, it saves the approved command **verbatim** into
`.claude/settings.local.json` — including any password, token, or
connection string that happened to be inside it:

```json
{ "permissions": { "allow": [
  "Bash(PGPASSWORD=•••••••• psql -h prod-db -U app)",
  "Bash(curl -H \"Authorization: Bearer …\" https://api.internal/…)"
] } }
```

That file is supposed to stay local. In practice it gets committed.

**Apiiro's research (November 2026)** found **1,122 public copies** of
`settings.local.json` containing **1,379 real secrets** — **2,539 secrets
across 1,994 public repos** once git history, shared `settings.json`, and
agent transcripts were included. GitGuardian separately reported
**31,088 secrets** in public Claude Code configs since January 2025.
(Exposure in public repos is what was measured; that is not proof each
secret was exploited — but a published secret must be treated as
compromised and rotated.)

The uncomfortable part: generic scanners miss exactly this class.
In Apiiro's sample, gitleaks flagged 564 of the 1,122 files and
TruffleHog 643; **neither flagged 215** — mostly passwords *inside
commands* (`PGPASSWORD=<password>`, `sshpass -p …`, `mysql -p…`, bearer headers,
connection strings), which don't look like provider tokens.

**agent-secret-sweep** is built for that gap: it knows where AI coding
agents write, understands the semantics of those files (allow-rules,
`mcpServers.*.env`, headers, transcripts), detects secrets hiding inside
commands, and can **redact them in place** without breaking your JSON.

## Quickstart (60 seconds)

> Not on PyPI yet — install from source or with pipx from git until the
> first PyPI release. No fake `pip install` instructions here.

```bash
git clone https://github.com/OsamehCode/agent-secret-sweep.git
cd agent-secret-sweep
python -m pip install -e .

agent-secret-sweep scan .          # scan the current project
agent-secret-sweep scan --home     # + ~/.claude, ~/.codex, Claude Desktop, …
agent-secret-sweep fix .           # dry-run: masked diff of what would change
agent-secret-sweep fix . --write --gitignore
```

Or without cloning, once you trust the source you've read:

```bash
pipx install git+https://github.com/OsamehCode/agent-secret-sweep.git
```

Try it on the bundled synthetic demo (all secrets fake, generated in a
temp dir at runtime so no secret-shaped literal is ever committed):

```bash
python examples/run_demo.py   # exits 0, findings shown masked
```

```text
CRITICAL .claude/settings.local.json:1  env-password-assignment  Swee…42 (15 chars)  [allow-rule]  $.permissions.allow[0]
HIGH     .claude/settings.local.json:1  authorization-header     swee…10 (30 chars)  [allow-rule]  $.permissions.allow[1]
CRITICAL .mcp.json:1                    openai-api-key           sk-p…OP (43 chars)  [mcp-env]     $.mcpServers.demo-db.env.OPENAI_API_KEY
CRITICAL .mcp.json:1                    connection-string-password Swee…99 (17 chars) [mcp-env]   $.mcpServers.demo-db.env.DATABASE_URL
CRITICAL AGENTS.md:6                    sshpass-password         Swee…s7 (17 chars)  [command]
```

Secrets are **never printed in full** — masked to at most the first 4 and
last 2 characters, in every output format and diff.

## What it scans

| Where | Files |
|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, `CLAUDE.md`, `CLAUDE.local.md`, `.mcp.json`, transcripts (`.claude/projects/**/*.jsonl`) |
| Cursor | `.cursor/mcp.json`, `.cursor/rules/*`, `.cursorrules` |
| Codex / Gemini / others | `.codex/config.toml`, `AGENTS.md`, `GEMINI.md`, `.continue/config.json`, `.aider.conf.yml` |
| VS Code / Claude Desktop | `.vscode/mcp.json`, `.vscode/settings.json`, `claude_desktop_config.json` |
| Env files | `.env*` — contents scanned, tracked/ignored status reported |
| Anything else | explicit file/dir paths; a project walk that skips `.git`, `node_modules`, venvs, binaries, and files > 2 MB (configurable) |

`--home` adds the user-level agent dirs (`~/.claude`, `~/.codex`,
`~/.cursor`, Claude Desktop config, …). `--history N` also scans the last
N commits of agent files via `git log -p`, because deleting the file does
not delete the secret from history.

## What it catches that generic scanners miss

- **Command-context secrets** — `PGPASSWORD=` / `MYSQL_PWD=`,
  `sshpass -p`, `mysql`/`mariadb -p<pass>`, passwords inside
  `postgres://` / `mysql://` / `mongodb+srv://` / `redis://` / `amqp://`
  URLs, `curl -H "Authorization: …"`, `-u user:pass`,
  `--password` / `--token` / `--api-key` flags.
- **Config semantics** — JSON is parsed and findings carry the JSON path
  (`$.permissions.allow[0]`, `$.mcpServers.db.env.API_KEY`), so you see
  *why* the secret is there, not just a line number.
- **Provider formats too** — OpenAI, Anthropic, GitHub, GitLab, AWS,
  Google, Slack, Stripe, Supabase (incl. `service_role` JWT context),
  npm, PyPI, Hugging Face, JWTs, private-key blocks, bearer tokens.
- **Low noise** — entropy scoring on generic candidates plus
  placeholder filtering (`${VAR}`, `$VAR`, `your-…`, `example`,
  `changeme`, `<…>`, `xxxx`, obvious test values).

## Fix mode

```bash
agent-secret-sweep fix .                 # dry-run, masked diff (default)
agent-secret-sweep fix . --write         # apply
agent-secret-sweep fix . --write --backup --gitignore
```

Redaction replaces the secret substring with a `${ENV_VAR}` placeholder
derived from context (`${PGPASSWORD}`, `${OPENAI_API_KEY}`, …), keeps
JSON valid (verified before writing), and `--gitignore` appends the
missing agent-local patterns (`.claude/settings.local.json`,
`CLAUDE.local.md`, `.env`, `.env.*`, `!.env.example`).

> ⚠️ **Rotate first.** Redaction is not remediation. Anything that was
> committed, pushed, or shared must be revoked and reissued. This tool
> never rewrites git history — use `git-filter-repo`/BFG for that, and
> rotate regardless.

## Pre-commit & CI

```bash
agent-secret-sweep hook install     # writes .git/hooks/pre-commit (explicit opt-in)
agent-secret-sweep check . --fail-on high          # CI: exit 1 on findings
agent-secret-sweep scan . --format sarif > results.sarif   # GitHub code scanning
agent-secret-sweep scan . --json
agent-secret-sweep scan . --allowlist .sweep-allowlist     # fingerprints to ignore
```

Exit codes: `0` clean · `1` findings at/above `--fail-on` · `2` usage/runtime error.

GitHub Actions:

```yaml
- run: pip install git+https://github.com/OsamehCode/agent-secret-sweep.git
- run: agent-secret-sweep check . --fail-on high
```

## Library API

```python
from agent_secret_sweep import scan_path, redact_text

for f in scan_path("."):
    print(f.severity, f.file, f.line, f.rule_id, f.masked, f.json_path)

clean_text, findings = redact_text(open(".claude/settings.local.json").read())
```

## How it compares

| | agent-secret-sweep | gitleaks | TruffleHog |
|---|---|---|---|
| Provider token formats | ✅ core set | ✅ extensive | ✅ extensive + verification |
| Secrets inside saved agent commands | ✅ the point | ⚠️ partial (215/1,122 missed by both in Apiiro's sample) | ⚠️ partial |
| Agent config semantics (allow-rules, MCP env, JSON paths) | ✅ | ❌ | ❌ |
| Safe in-place redaction + `.gitignore` repair | ✅ | ❌ | ❌ |
| Live credential verification | ❌ (zero network, by design) | ❌ | ✅ |
| Git history scanning | ⚠️ agent files, bounded | ✅ full | ✅ full |
| Dependencies | none (stdlib) | Go binary | Go binary |

This is a complement, not a replacement: keep gitleaks/TruffleHog for
whole-repo and verified scanning; run this for the agent-specific blind
spot and the cleanup.

## Honest limits

- Pattern-based detection: novel formats and heavily obfuscated secrets
  will be missed; generic rules can false-positive (allowlist by
  fingerprint).
- It cannot clean git history and cannot un-publish a pushed secret.
  **Rotate exposed secrets.**
- No network means no live verification of whether a key still works.
- Transcripts are scanned as text; very large files (> 2 MB default)
  are skipped unless you raise `--max-size-mb`.

## FAQ

**Does it send my secrets anywhere?** No. Zero network, stdlib only, and
output is masked. Read the source — it's small on purpose.

**Will `fix` break my settings?** It replaces only the secret substring
with `${ENV_VAR}`, re-parses JSON before writing, and defaults to
dry-run. Use `--backup` for `.bak` files. You still need to export the
real values in your shell/CI for the placeholders to resolve.

**My secret is already pushed. Now what?** Rotate it now, then purge
history (`git-filter-repo`/BFG) and force-push if your team agrees.
Redacting the working tree alone changes nothing about exposure.

**Why not just gitignore `settings.local.json`?** You should —
`fix --gitignore` does it — but shared `settings.json`, `.mcp.json`,
`AGENTS.md`, and transcripts are meant to be committed, and secrets
land in those too.

## Development

```bash
python -m pip install -e ".[dev]"
pytest -q
```

MIT © Osameh Zabihizadeh. Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Never commit a real secret, even in tests.

<div align="center">
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:1a1a1a,100:000000&height=120&section=footer" alt="" width="100%"/>
</div>
