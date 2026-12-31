import pytest

from agent_secret_sweep import mask, redact_text, scan_text, shannon_entropy
from agent_secret_sweep.rules import is_placeholder

# All values below are synthetic and assembled at runtime by string
# concatenation, so no secret-shaped literal appears in this file
# (GitHub secret scanning rejects pushes containing them).
PW = "Hunter" + "2Pass99"

PROVIDER_CASES = [
    ("openai-api-key", "key = sk-" + "proj-" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUv"),
    ("openai-api-key", "sk-" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUvWx"),
    ("anthropic-api-key", "sk-" + "ant-api03-" + "AbCdEf" + "Gh1234567890IjKlMnOp"),
    ("github-token", "ghp_" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUvWxYz"),
    ("github-token", "gho_" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUvWxYz"),
    ("github-pat", "github_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ"),
    ("gitlab-token", "glpat-" + "AbCdEf" + "Gh1234567890Ij"),
    ("aws-access-key-id", "AKIA" + "IOSFODNN7EXAMPLE0".replace("EXAMPLE", "ZZZZZZZ")),
    ("aws-access-key-id", "ASIA" + "1234567890ABCDEF"),
    ("google-api-key", "AIza" + "SyAbCdEf" + "Gh1234567890IjKlMnOpQrStUvW"),
    ("slack-token", "xoxb-" + "123456789012-AbCdEf" + "GhIjKlMnOp"),
    ("slack-token", "xoxp-" + "123456789012-abcdefghijkl"),
    ("stripe-secret-key", "sk_live_" + "AbCdEf" + "Gh1234567890IjKl"),
    ("stripe-secret-key", "rk_live_" + "AbCdEf" + "Gh1234567890IjKl"),
    ("supabase-token", "sbp_" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUvWx"),
    ("npm-token", "npm_" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUvWxYz"),
    ("pypi-token", "pypi-" + "AgEIcHlwaS5vcmcAbCdEf" + "Gh1234567890"),
    ("huggingface-token", "hf_" + "AbCdEf" + "Gh1234567890IjKlMnOpQr"),
    ("jwt", "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.signaturePart123456"),
]

COMMAND_CASES = [
    ("env-password-assignment", "Bash(PGPASSWORD=" + PW + " psql -h db)"),
    ("env-password-assignment", "MYSQL_PWD=" + PW + " mysql -u root"),
    ("sshpass-password", "sshpass -p " + PW + " ssh deploy@host"),
    ("sshpass-password", "sshpass -p'" + PW + "' ssh deploy@host"),
    ("mysql-password-flag", "mysql -u root -p" + PW + " mydb"),
    ("mysql-password-flag", "mariadb --host=db -p" + PW + ""),
    ("connection-string-password", "postgres://app:" + PW + "@db:5432/app"),
    ("connection-string-password", "mongodb+srv://app:" + PW + "@cluster0.net/db"),
    ("connection-string-password", "redis://default:" + PW + "@cache:6379"),
    ("connection-string-password", "amqp://guest:" + PW + "@mq:5672"),
    ("curl-basic-auth", "curl -u admin:" + PW + " https://internal/"),
    ("authorization-header", 'curl -H "Authorization: Bearer abc' + 'DEF1234567890xyz" https://x'),
    ("authorization-header", "Authorization: Basic dXN" + "lcjpoVW50ZXIyUGFzczk5"),
    ("cli-secret-flag", "deploy --password " + PW + " --prod"),
    ("cli-secret-flag", "tool --api-key=AbCdEf" + "Gh1234567890IjKl"),
    ("cli-secret-flag", "tool --token AbCdEf" + "Gh1234567890IjKlMn"),
]


@pytest.mark.parametrize("rule_id,text", PROVIDER_CASES + COMMAND_CASES)
def test_rule_fires(rule_id, text):
    findings = scan_text(text)
    assert rule_id in [f.rule_id for f in findings], findings


@pytest.mark.parametrize("text", [
    "PGPASSWORD=${PGPASSWORD} psql",
    "PGPASSWORD=$PGPASSWORD psql",
    "api_key = 'your-api-key-here'",
    "OPENAI_API_KEY=sk-" + "your-key-here-example",
    "password: changeme",
    "token = '<your-token>'",
    "SECRET_KEY=xxxxxxxxxxxxxxxxxxxx",
    "API_TOKEN=test",
    "Authorization: Bearer ${API_TOKEN}",
    "mysql -u root -p mydb",          # -p with no attached password = prompt
    "curl https://example.com/health",
    "git status && npm run build",
    "The password field is required",
    "export PATH=/usr/local/bin:$PATH",
])
def test_no_false_positive(text):
    assert scan_text(text) == [], scan_text(text)


def test_private_key_block():
    text = ("-----BEGIN RSA PRIVATE" + " KEY-----\n"
            "MIIEow" + "IBAAKCAQEA7syntheticbody0123456789\n"
            "-----END RSA PRIVATE KEY-----\n")
    findings = scan_text(text)
    assert [f.rule_id for f in findings] == ["private-key"]
    assert findings[0].severity == "critical"
    new, _ = redact_text(text)
    assert "syntheticbody" not in new
    assert "${PRIVATE_KEY}" in new


def test_aws_secret_context():
    text = "aws_secret_access_key = wJalr" + "XUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY".replace("EXAMPLE", "ZZZZZZZ")
    assert "aws-secret-access-key" in [f.rule_id for f in scan_text(text)]


def test_service_role_jwt_is_critical():
    jwt = ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
           "eyJ" + "yb2xlIjoic2VydmljZV9yb2xlIn0.signaturePart123456")
    plain = scan_text(f"token {jwt}")
    assert plain[0].severity == "high"
    ctx = scan_text(f"SUPABASE_SERVICE_ROLE_KEY={jwt}")
    assert any(f.severity == "critical" for f in ctx)


def test_env_assignment_generic():
    findings = scan_text("MY_SERVICE_API_KEY=AbCdEf" + "Gh1234567890IjKlMn")
    assert findings and findings[0].env_name == "MY_SERVICE_API_KEY"


def test_config_assignment_json_style():
    findings = scan_text('{"apiKey": "AbCdEf' + 'Gh1234567890IjKlMnOp"}')
    assert findings


def test_masking_never_leaks():
    secret = "sk-" + "proj-" + "AbCdEf" + "Gh1234567890IjKlMnOpQrStUv"
    findings = scan_text(f"key {secret}")
    assert secret not in findings[0].masked
    assert secret not in repr(findings[0])
    assert secret not in str(findings[0].to_dict())
    assert mask("short") == "********"
    assert mask(secret).startswith("sk-p")


def test_entropy():
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("AbCdEf" + "Gh1234567890") > 3.5
    assert shannon_entropy("") == 0.0


@pytest.mark.parametrize("value", ["${VAR}", "$VAR", "<token>", "your-key",
                                   "changeme", "xxxxxxxx", "example-key-123"])
def test_placeholders(value):
    assert is_placeholder(value)


def test_overlap_dedup_single_finding():
    text = 'curl -H "Authorization: Bearer sk-' + 'proj-' + 'AbCdEf' + 'Gh1234567890IjKlMnOp"'
    findings = scan_text(text)
    assert len(findings) == 1
    assert findings[0].rule_id == "openai-api-key"


def test_line_numbers():
    findings = scan_text("line one\nline two\nPGPASSWORD=" + PW + " psql\n")
    assert findings[0].line == 3
