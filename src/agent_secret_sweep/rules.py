"""Detection rules: provider formats + secrets hiding inside commands.

The command-context rules are the point of this tool. Generic scanners
flag a bare ``sk-...`` token; they routinely miss a database password assignment
sitting inside a shell command that an AI coding agent saved into an
allow-rule (``"Yes, and don't ask again"`` stores the approved command
verbatim, secret included).
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    severity: str  # critical | high | medium
    env_name: str  # placeholder used by fix mode
    description: str
    min_entropy: float = 0.0  # applied to the captured secret, if > 0


def _r(id_, pat, sev, env, desc, ent=0.0, flags=0):
    return Rule(id_, re.compile(pat, flags), sev, env, desc, ent)


# Order matters: specific rules first; overlapping matches are de-duplicated
# keeping the earliest (most specific) rule.
RULES: list[Rule] = [
    # --- private keys (multiline handled in scanner) ---
    _r("private-key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
       "critical", "PRIVATE_KEY", "Private key block"),
    # --- provider token formats ---
    _r("anthropic-api-key", r"(?P<secret>sk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,})",
       "critical", "ANTHROPIC_API_KEY", "Anthropic API key"),
    _r("openai-api-key", r"(?P<secret>sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})",
       "critical", "OPENAI_API_KEY", "OpenAI API key"),
    _r("github-token", r"(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,})",
       "critical", "GITHUB_TOKEN", "GitHub token"),
    _r("github-pat", r"(?P<secret>github_pat_[A-Za-z0-9_]{20,})",
       "critical", "GITHUB_TOKEN", "GitHub fine-grained PAT"),
    _r("gitlab-token", r"(?P<secret>glpat-[A-Za-z0-9_-]{20,})",
       "critical", "GITLAB_TOKEN", "GitLab personal access token"),
    _r("aws-access-key-id", r"(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})",
       "high", "AWS_ACCESS_KEY_ID", "AWS access key ID"),
    _r("aws-secret-access-key",
       r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?(?P<secret>[A-Za-z0-9/+=]{40})",
       "critical", "AWS_SECRET_ACCESS_KEY", "AWS secret access key"),
    _r("google-api-key", r"(?P<secret>AIza[0-9A-Za-z_-]{35})",
       "high", "GOOGLE_API_KEY", "Google API key"),
    _r("slack-token", r"(?P<secret>xox[baprs]-[A-Za-z0-9-]{10,})",
       "critical", "SLACK_TOKEN", "Slack token"),
    _r("stripe-secret-key", r"(?P<secret>[sr]k_live_[A-Za-z0-9]{16,})",
       "critical", "STRIPE_SECRET_KEY", "Stripe live secret key"),
    _r("stripe-webhook-secret", r"(?P<secret>whsec_[A-Za-z0-9]{16,})",
       "high", "STRIPE_WEBHOOK_SECRET", "Stripe webhook secret"),
    _r("supabase-token", r"(?P<secret>sbp_[A-Za-z0-9]{20,})",
       "critical", "SUPABASE_ACCESS_TOKEN", "Supabase access token"),
    _r("npm-token", r"(?P<secret>npm_[A-Za-z0-9]{36,})",
       "critical", "NPM_TOKEN", "npm access token"),
    _r("pypi-token", r"(?P<secret>pypi-[A-Za-z0-9_-]{20,})",
       "critical", "PYPI_TOKEN", "PyPI API token"),
    _r("huggingface-token", r"(?P<secret>hf_[A-Za-z0-9]{20,})",
       "high", "HF_TOKEN", "Hugging Face token"),
    _r("jwt", r"(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})",
       "high", "JWT_TOKEN", "JSON Web Token (service_role keys are critical)"),
    # --- command-context secrets (the ones generic scanners miss) ---
    _r("env-password-assignment",
       r"\b(?P<name>PGPASSWORD|MYSQL_PWD|PGPASS|REDISCLI_AUTH|MONGO_PASSWORD)\s*=\s*[\"']?(?P<secret>[^\s\"';]+)",
       "critical", "", "Database password in a command environment assignment"),
    _r("sshpass-password",
       r"\bsshpass\s+(?:-p\s*|-p)(?:\"(?P<secret>[^\"]+)\"|'(?P<secret2>[^']+)'|(?P<secret3>[^\s\"']+))",
       "critical", "SSH_PASSWORD", "sshpass password on the command line"),
    _r("mysql-password-flag",
       r"\b(?:mysql|mariadb|mysqldump|mariadb-dump)\b[^\n]*?\s-p(?P<secret>[^\s\"']+)",
       "critical", "MYSQL_PASSWORD", "MySQL/MariaDB password after -p"),
    _r("connection-string-password",
       r"(?P<scheme>postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^/\s:@\"']+:(?P<secret>[^@\s\"'/]+)@",
       "critical", "DATABASE_PASSWORD", "Password inside a connection URL"),
    _r("curl-basic-auth",
       r"(?:-u|--user)\s+[\"']?[^:\s\"']+:(?P<secret>[^\s\"']+)",
       "high", "API_PASSWORD", "Basic-auth password in a curl-style -u flag"),
    _r("authorization-header",
       r"(?i)authorization\s*:\s*(?:bearer|basic|token)\s+(?P<secret>[A-Za-z0-9._~+/=-]{8,})",
       "high", "API_TOKEN", "Authorization header credential"),
    _r("bearer-token", r"(?i)\bbearer\s+(?P<secret>[A-Za-z0-9._~+/=-]{16,})",
       "high", "API_TOKEN", "Bearer token", ent=2.5),
    _r("cli-secret-flag",
       r"(?i)--(?P<name>password|passwd|token|api[-_]?key|secret|auth[-_]?token)(?:\s+|=)[\"']?(?P<secret>[^\s\"']+)",
       "high", "", "Secret passed as a CLI flag value"),
    # --- generic assignments (env / config) ---
    _r("config-secret-assignment",
       r"(?i)[\"']?(?P<name>[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|credential|private[_-]?key)[A-Za-z0-9_.-]*)[\"']?\s*[:=]\s*[\"'](?P<secret>[^\"']{8,})[\"']",
       "high", "", "Secret-looking config value", ent=2.0),
    _r("env-secret-assignment",
       r"\b(?P<name>[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Z0-9_]*)\s*=\s*[\"']?(?P<secret>[^\s\"';]{8,})",
       "high", "", "Secret-looking environment assignment", ent=2.0),
]

SEVERITY_ORDER = {"medium": 1, "high": 2, "critical": 3}

_PLACEHOLDER_HINTS = (
    "your-", "your_", "example", "changeme", "change-me", "placeholder",
    "redacted", "xxxx", "insert-", "replace-", "replace_", "<your",
    "todo", "dummy-value", "sample-", "fake-example",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_placeholder(value: str) -> bool:
    """True for values that are obviously not real secrets."""
    v = value.strip().strip("\"'")
    low = v.lower()
    if not v:
        return True
    if v.startswith(("${", "$", "<", "{{", "%")) and (
        v.endswith(("}", ">", "}}")) or re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", v)
    ):
        return True
    if re.fullmatch(r"\$\{[^}]+\}", v) or re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", v):
        return True
    if any(h in low for h in _PLACEHOLDER_HINTS):
        return True
    if low in {"true", "false", "null", "none", "undefined", "password",
               "secret", "token", "test", "testing", "localhost"}:
        return True
    if len(set(v)) <= 2 and len(v) >= 6:  # aaaaaaaa, xxxxxxxx, 12121212
        return True
    if re.fullmatch(r"[xX*.\-_•…]+", v):
        return True
    # obvious test/dummy values in an otherwise secret-looking slot
    if re.fullmatch(r"(?i)(test|dummy|fake|sample|demo)[-_]?[a-z0-9]{0,12}", v):
        return True
    return False


def mask(secret: str) -> str:
    """Mask a secret for display: at most first 4 + last 2 chars."""
    s = secret.strip()
    if len(s) <= 8:
        return "********"
    return f"{s[:4]}…{s[-2:]} ({len(s)} chars)"
