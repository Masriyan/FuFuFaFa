# Detection rules

Every `*.yaml` file in this folder is loaded by `fufufafa secret scan`, on top of the built-in patterns in `src/scanners/secrets/patterns.py`.

| File | Covers |
|---|---|
| `custom_secrets.yaml` | Cloud keys, connection strings, web frameworks, generic credentials |
| `ai_providers.yaml` | OpenAI, Anthropic, Hugging Face and other AI providers |
| `cloud_platforms.yaml` | Azure, Google Cloud, AWS, DigitalOcean, Cloudflare and others |
| `devops_tools.yaml` | CI/CD, Vault, Terraform, Kubernetes, monitoring, package registries |
| `saas_payments.yaml` | Messaging, payment providers (including Midtrans and Xendit), productivity tools |

## Add your own

Keep private rules outside the repository and pass them in:

```bash
fufufafa rules validate ./my-rules.yaml
fufufafa secret scan . --rules ./my-rules.yaml      # or set FUFUFAFA_SECRET_RULES_PATH
```

```yaml
rules:
  - id: ACME-INTERNAL-TOKEN
    name: Acme Internal Token
    pattern: '\bacme_(?P<secret>[a-f0-9]{40})\b'
    severity: high
    description: Detects tokens of the Acme internal API
    suggestion: Rotate the token in the Acme portal
    keywords: ["acme_"]
```

| Field | Required | Meaning |
|---|---|---|
| `id`, `name`, `description`, `suggestion` | yes | `id` must be unique across all files |
| `pattern` | yes | Python regex, case-sensitive. Start with `(?i)` to ignore case |
| `severity` | yes | `critical`, `high`, `medium`, `low` or `info` |
| `keywords` | no | The regex runs only if the file contains one of these (case ignored). Makes scans much faster |
| `file_patterns`, `exclude_patterns` | no | Globs, matched against the relative path and the file name |
| `confidence` | no | 0 to 1, default 0.9. When two rules match the same text, the higher one is reported |
| `placeholders` | no | `true` drops values such as `changeme` or `${PASSWORD}` |
| `enabled` | no | `false` switches the rule off |

Tips:

- Put the sensitive part in `(?P<secret>...)`. Only that part is masked in reports and compared with other rules.
- Write quotes as `\x27` inside single-quoted YAML. A backslash does not escape `'` there.
- Give repeats an upper limit, such as `{20,200}`, so that large files stay fast.
