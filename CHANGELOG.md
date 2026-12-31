# Changelog

## 0.1.0 — 2026-12-31

Initial release.

- Agent-aware discovery (Claude Code, Cursor, Codex, MCP configs, `.env*`,
  transcripts) with optional `--home` scan.
- Provider-format rules (OpenAI, Anthropic, GitHub, GitLab, AWS, Google,
  Slack, Stripe, Supabase, npm, PyPI, Hugging Face, JWT, private keys).
- Command-context rules: `PGPASSWORD=`, `sshpass -p`, `mysql -p`,
  connection-string passwords, Authorization headers, CLI secret flags —
  the class generic scanners miss inside saved allow-rules.
- JSON-path reporting (allow-rules, `mcpServers.*.env`, headers), entropy
  scoring, placeholder filtering, masked output everywhere.
- Git awareness: tracked/ignored status, `.gitignore` coverage warnings,
  bounded `--history` scan of agent files.
- `fix` mode with dry-run, masked diffs, `${ENV_VAR}` placeholders,
  JSON validity preservation, `--gitignore` repair.
- `check` CI mode, pre-commit `hook install`, JSON + SARIF 2.1.0 output,
  allowlist by fingerprint.
