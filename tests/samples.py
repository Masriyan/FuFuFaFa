"""
Fake credentials for tests.

They are put together at run time, so that no file in this repository contains a
string that looks like a real token. GitHub push protection would block it.
"""

import random
import string

HEX = "0123456789abcdef"
ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits
# 0, 1, 8 and 9 cannot appear in an AWS access key ID
BASE32 = string.ascii_uppercase + "234567"


def rnd(chars: str, length: int, seed: int = 7) -> str:
    """Repeatable random text."""
    return "".join(random.Random(f"{seed}/{length}/{chars}").choices(chars, k=length))


def aws_key_id(seed: int = 7) -> str:
    return "AK" + "IA" + rnd(BASE32, 16, seed)


def github_token(seed: int = 7) -> str:
    return "gh" + "p_" + rnd(ALNUM, 36, seed)


def private_key() -> str:
    body = "\n".join(rnd(ALNUM + "+/", 64, i) for i in range(12))
    kind = "RSA PRIVATE" + " KEY"
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----"


def _uuid(seed: int = 7) -> str:
    return "-".join(rnd(HEX, n, seed) for n in (8, 4, 4, 4, 12))


PASSWORD = rnd(ALNUM, 14)

# Rule ID -> (file name, file content, the secret in it)
_V = {
    "CLOUD-AZURE-CLIENT-SECRET": "aB3" + "8" + "Q~" + rnd(ALNUM, 34),
    "CLOUD-GCP-OAUTH-SECRET": "GOCSPX" + "-" + rnd(ALNUM, 28),
    "CLOUD-GCP-ACCESS-TOKEN": "ya29" + "." + rnd(ALNUM, 120),
    "CLOUD-AWS-BEDROCK-KEY": "AB" + "SK" + rnd(ALNUM, 128),
    "CLOUD-AWS-MWS-TOKEN": "amzn" + ".mws." + _uuid(),
    "CLOUD-ALIBABA-ACCESS-KEY": "LT" + "AI" + rnd(ALNUM, 20),
    "CLOUD-TENCENT-SECRET-ID": "AK" + "ID" + rnd(ALNUM, 32),
    "CLOUD-DIGITALOCEAN-TOKEN": "dop" + "_v1_" + rnd(HEX, 64),
    "CLOUD-CLOUDFLARE-ORIGIN-CA": "v1" + ".0-" + rnd(HEX, 24) + "-" + rnd(HEX, 146),
    "CLOUD-DATABRICKS-TOKEN": "da" + "pi" + rnd(HEX, 32),
    "CLOUD-PLANETSCALE-TOKEN": "pscale" + "_tkn_" + rnd(ALNUM, 43),
    "CLOUD-SUPABASE-KEY": "sb" + "p_" + rnd(HEX, 40),
    "CLOUD-FLY-TOKEN": "fo" + "1_" + rnd(ALNUM, 43),
    "CLOUD-HEROKU-TOKEN": "HR" + "KU-" + rnd(ALNUM, 60),
    "DEVOPS-GITLAB-TOKEN": "gl" + "rt-" + rnd(ALNUM, 20),
    "DEVOPS-ATLASSIAN-TOKEN": "ATA" + "TT3" + rnd(ALNUM, 186),
    "DEVOPS-BITBUCKET-TOKEN": "AT" + "BB" + rnd(ALNUM, 32),
    "DEVOPS-VAULT-TOKEN": "hv" + "s." + rnd(ALNUM, 90),
    "DEVOPS-TERRAFORM-CLOUD-TOKEN": rnd(ALNUM, 14) + ".atlas" + "v1." + rnd(ALNUM, 67),
    "DEVOPS-PULUMI-TOKEN": "pu" + "l-" + rnd(HEX, 40),
    "DEVOPS-DOPPLER-TOKEN": "dp" + ".pt." + rnd(ALNUM, 43),
    "DEVOPS-1PASSWORD-SERVICE-TOKEN": "ops" + "_eyJ" + rnd(ALNUM, 400),
    "DEVOPS-AGE-SECRET-KEY": "AGE-SECRET" + "-KEY-1" + rnd(UPPER, 58),
    "DEVOPS-TAILSCALE-KEY": "ts" + "key-auth-" + rnd(ALNUM, 12) + "-" + rnd(ALNUM, 32),
    "DEVOPS-GRAFANA-TOKEN": "gl" + "sa_" + rnd(ALNUM, 32) + "_" + rnd(HEX, 8),
    "DEVOPS-SENTRY-TOKEN": "sntr" + "yu_" + rnd(HEX, 64),
    "DEVOPS-NEWRELIC-KEY": "NR" + "AK-" + rnd(UPPER, 27),
    "DEVOPS-DOCKERHUB-TOKEN": "dckr" + "_pat_" + rnd(ALNUM, 27),
    "DEVOPS-RUBYGEMS-KEY": "ruby" + "gems_" + rnd(HEX, 48),
    "DEVOPS-ARTIFACTORY-KEY": "AK" + "Cp" + rnd(ALNUM, 69),
    "SAAS-SLACK-APP-TOKEN": "xa" + "pp-1-" + rnd(UPPER, 11) + "-1234567890123-" + rnd(HEX, 64),
    "SAAS-MAILCHIMP-KEY": rnd(HEX, 32) + "-u" + "s12",
    "SAAS-BREVO-KEY": "xkey" + "sib-" + rnd(HEX, 64) + "-" + rnd(ALNUM, 16),
    "SAAS-STRIPE-WEBHOOK-SECRET": "wh" + "sec_" + rnd(ALNUM, 32),
    "SAAS-MIDTRANS-SERVER-KEY": "SB-Mid" + "-server-" + rnd(ALNUM, 24),
    "SAAS-XENDIT-KEY": "xnd" + "_production_" + rnd(ALNUM, 60),
    "SAAS-SQUARE-TOKEN": "sq0" + "atp-" + rnd(ALNUM, 22),
    "SAAS-SHOPIFY-TOKEN": "shp" + "at_" + rnd(HEX, 32),
    "SAAS-PAYPAL-BRAINTREE-TOKEN": "access_token"
    + "$production$"
    + rnd(HEX, 16)
    + "$"
    + rnd(HEX, 32),
    "SAAS-NOTION-TOKEN": "nt" + "n_" + rnd(ALNUM, 46),
    "SAAS-LINEAR-KEY": "lin" + "_api_" + rnd(ALNUM, 40),
    "SAAS-AIRTABLE-TOKEN": "pa" + "t" + rnd(ALNUM, 14) + "." + rnd(HEX, 64),
    "SAAS-POSTMAN-KEY": "PM" + "AK-" + rnd(HEX, 24) + "-" + rnd(HEX, 34),
    "SAAS-FIGMA-TOKEN": "fi" + "gd_" + rnd(ALNUM, 40),
    "CUSTOM-OPENAI-API-KEY": "sk-" + "proj-" + rnd(ALNUM, 74) + "T3Blbk" + "FJ" + rnd(ALNUM, 74, 8),
    "CUSTOM-ANTHROPIC-API-KEY": "sk-" + "ant-api03-" + rnd(ALNUM, 93) + "AA",
    "CUSTOM-OPENROUTER-API-KEY": "sk-" + "or-v1-" + rnd(HEX, 64),
    "CUSTOM-HUGGINGFACE-TOKEN": "h" + "f_" + rnd(string.ascii_letters, 34),
    "CUSTOM-GROQ-API-KEY": "gs" + "k_" + rnd(ALNUM, 52),
    "CUSTOM-XAI-API-KEY": "xa" + "i-" + rnd(ALNUM, 80),
    "CUSTOM-REPLICATE-TOKEN": "r" + "8_" + rnd(ALNUM, 37),
    "CUSTOM-PERPLEXITY-API-KEY": "pp" + "lx-" + rnd(ALNUM, 48),
    "CUSTOM-LANGSMITH-KEY": "lsv2" + "_pt_" + rnd(HEX, 32) + "_" + rnd(HEX, 10),
    "CUSTOM-SENDGRID-API-KEY": "S" + "G." + rnd(ALNUM, 22) + "." + rnd(ALNUM, 43),
    "CUSTOM-TWILIO-API-KEY": "S" + "K" + rnd(HEX, 32),
    "CUSTOM-MAPBOX-TOKEN": "p" + "k.eyJ1" + rnd(ALNUM, 80) + "." + rnd(ALNUM, 22),
    "CUSTOM-MAPBOX-SECRET": "s" + "k.eyJ1" + rnd(ALNUM, 80) + "." + rnd(ALNUM, 22),
}
SAMPLES = {rule: ("app.py", f'value = "{v}"\n', v) for rule, v in _V.items()}


def _uri(scheme: str) -> tuple[str, str, str]:
    return "settings.yaml", f"url: {scheme}://app:{PASSWORD}@db.internal.corp:5432/main\n", PASSWORD


_B64 = rnd(ALNUM, 400)
_DOCKER = rnd(ALNUM, 40)
_HEX128 = rnd(HEX, 128)
_HEX64 = rnd(HEX, 64)
_KEY86 = rnd(ALNUM, 86) + "=="
_KEY43 = rnd(ALNUM, 43) + "="
_KEY50 = rnd(ALNUM, 50)
_DISCORD = "112233445566778899/" + rnd(ALNUM, 68)
_TEAMS = f"{_uuid(1)}@{_uuid(2)}/IncomingWebhook/{rnd(HEX, 32)}/{_uuid(3)}"
_MAILGUN = "ke" + "y-" + rnd(HEX, 32)
_GCP = '{"type": "service_account", "private_key": "' + private_key().replace("\n", "\\n") + '"}'

SAMPLES |= {
    "CLOUD-CLOUDFLARE-TOKEN": (".env", f"CLOUDFLARE_API_TOKEN={rnd(ALNUM, 40)}\n", rnd(ALNUM, 40)),
    "DEVOPS-KUBECONFIG-KEY": ("config", f"    client-key-data: {_B64}\n", _B64),
    "SAAS-DISCORD-WEBHOOK": (
        "a.js",
        f'"https://discord.com/api/web' f'hooks/{_DISCORD}"',
        _DISCORD,
    ),
    "SAAS-TEAMS-WEBHOOK": (
        "a.js",
        f'"https://corp.webhook.office' f'.com/webhookb2/{_TEAMS}"',
        _TEAMS,
    ),
    "SAAS-MAILGUN-KEY": (".env", f"MAILGUN_API={_MAILGUN}\n", _MAILGUN),
    "CUSTOM-AI-KEY-ASSIGNMENT": (".env", f"DEEPSEEK_API_KEY={_KEY50}\n", _KEY50),
    "CUSTOM-GCP-SERVICE-ACCOUNT": ("sa.json", _GCP, "PRIVATE"),
    "CUSTOM-AZURE-CONNECTION-STRING": (
        ".env",
        f"S=DefaultEndpointsProtocol=https;AccountName=corpdata;Account" f"Key={_KEY86}\n",
        _KEY86,
    ),
    "CUSTOM-AZURE-SAS-TOKEN": (
        "a.txt",
        f"https://x.blob.core.windows.net/c?sv=2024-01-01&s" f"ig={_KEY43}&se=1",
        _KEY43,
    ),
    "CUSTOM-MONGO-URI": _uri("mongodb+srv"),
    "CUSTOM-POSTGRES-URI": _uri("postgresql"),
    "CUSTOM-MYSQL-URI": _uri("mysql"),
    "CUSTOM-REDIS-URI": _uri("redis"),
    "CUSTOM-AMQP-URI": _uri("amqps"),
    "CUSTOM-URL-CREDENTIALS": _uri("https"),
    "CUSTOM-DJANGO-SECRET": ("settings.py", f'SECRET_KEY = "{_KEY50}"\n', _KEY50),
    "CUSTOM-FLASK-SECRET": ("app.py", f'app.secret_key = "{PASSWORD}"\n', PASSWORD),
    "CUSTOM-RAILS-SECRET": ("secrets.yml", f"  secret_key_base: {_HEX128}\n", _HEX128),
    "CUSTOM-LARAVEL-KEY": (".env", f"APP_KEY=base64:{_KEY43}\n", _KEY43),
    "CUSTOM-WORDPRESS-SALT": ("wp-config.php", f"define( 'AUTH_KEY', '{_KEY50}' );\n", _KEY50),
    "CUSTOM-ASPNET-CONNECTION": (
        "web.config",
        f'"Server=sql1;Database=shop;User Id=sa;Password={PASSWORD};"',
        PASSWORD,
    ),
    "CUSTOM-HARDCODED-PASSWORD": ("a.py", f'db_password = "{PASSWORD}"\n', PASSWORD),
    "CUSTOM-BEARER-TOKEN": ("a.sh", f'curl -H "Authorization: Bearer {_KEY50}"', _KEY50),
    "CUSTOM-BASIC-AUTH": ("a.sh", f'curl -H "Authorization: Basic {_DOCKER}"', _DOCKER),
    "CUSTOM-NETRC": (".netrc", f"machine git.corp login bob password {PASSWORD}\n", PASSWORD),
    "CUSTOM-DOCKER-AUTH": (
        "config.json",
        f'{{"auths": {{"r": {{"auth": "{_DOCKER}"}}}}}}',
        _DOCKER,
    ),
}
