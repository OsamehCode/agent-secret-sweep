# Contributing

Thanks for helping. Ground rules:

- **Never commit a real secret**, even in a test. Assemble synthetic
  values at runtime by string concatenation (see `tests/test_rules.py`),
  never as secret-shaped literals — GitHub secret scanning rejects them and check `agent-secret-sweep check .`
  passes before pushing. Note: the demo project intentionally contains
  synthetic findings, so scan `src/` and `tests/` for the clean check.
- Stdlib only, zero network. New dependencies need a very good reason.
- Every new rule needs tests: a positive case, a placeholder/negative
  case, and a masking assertion (full secret never appears in output).
- Run `pytest -q` before opening a PR. Python 3.11+.

Rule ideas especially welcome: new agent config formats and new
command-context patterns (the secrets hiding inside saved commands).
