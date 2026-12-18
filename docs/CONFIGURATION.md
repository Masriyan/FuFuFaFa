# Configuration

Options on the command line win over environment variables, and those over the `.env` file of the current directory. `fufufafa config` shows the result.

| Variable | Default | Meaning |
|---|---|---|
| `FUFUFAFA_ENV_FILE` | `.env` | Another settings file. Empty: none. Only from the real environment |
| `FUFUFAFA_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |
| **AWS** | | |
| `FUFUFAFA_AWS_PROFILE` | | Profile name |
| `FUFUFAFA_AWS_REGION` | `us-east-1` | Region for global services |
| `FUFUFAFA_AWS_ASSUME_ROLE_ARN` | | Role to assume. Its credentials are renewed during long scans |
| `FUFUFAFA_AWS_EXTERNAL_ID` | | External ID for that role |
| `FUFUFAFA_AWS_ACCESS_KEY_ID`, `FUFUFAFA_AWS_SECRET_ACCESS_KEY`, `FUFUFAFA_AWS_SESSION_TOKEN` | | Static credentials. Profiles and roles are safer |
| `FUFUFAFA_MAX_CONCURRENT_SCANS` | `5` | Parallel AWS checks |
| `FUFUFAFA_SCAN_TIMEOUT` | `3600` | Seconds, for Checkov, Trivy and Celery |
| **Secrets** | | |
| `FUFUFAFA_SECRET_ENTROPY_THRESHOLD` | `4.5` | 3.0 to 6.0. Higher reports less |
| `FUFUFAFA_SECRET_MAX_FILE_SIZE_MB` | `10` | Larger files make the scan incomplete |
| `FUFUFAFA_SECRET_SCAN_GIT_HISTORY` | `true` | |
| `FUFUFAFA_SECRET_MAX_COMMITS` | `1000` | More commits make the scan incomplete |
| `FUFUFAFA_SECRET_RULES_PATH` | | Extra YAML rules |
| `FUFUFAFA_GIT_TOKEN` | | Token to clone private https repositories |
| `FUFUFAFA_GIT_TOKEN_HOST` | `github.com` | The only host that gets the token |
| **IaC** | | |
| `FUFUFAFA_IAC_SKIP_CHECKS` | `[]` | JSON list of check IDs |
| `FUFUFAFA_IAC_CUSTOM_RULES_PATH` | | Directory with Python checks. **Runs code**, so it is refused in `.env` |
| **Reports** | | |
| `FUFUFAFA_REPORT_OUTPUT_DIR` | `./reports` | |
| `FUFUFAFA_REPORT_FORMAT` | `json` | |
| **Notifications** | | |
| `FUFUFAFA_WEBHOOK_TYPE` | `generic` | `slack`, `teams`, `discord`, `pagerduty` or `generic` |
| `FUFUFAFA_WEBHOOK_URL` | | |
| `FUFUFAFA_WEBHOOK_MIN_SEVERITY` | `high` | |
| `FUFUFAFA_WEBHOOK_SECRET` | | HMAC key (generic) or routing key (PagerDuty) |
| **Database and worker** | | |
| `FUFUFAFA_POSTGRES_HOST`, `FUFUFAFA_POSTGRES_PORT`, `FUFUFAFA_POSTGRES_USER`, `FUFUFAFA_POSTGRES_DB` | `localhost`, `5432`, `fufufafa`, `fufufafa` | |
| `FUFUFAFA_POSTGRES_PASSWORD` | | No default |
| `FUFUFAFA_DATABASE_URL` | | SQLAlchemy URL. Replaces the values above |
| `FUFUFAFA_REDIS_HOST`, `FUFUFAFA_REDIS_PORT`, `FUFUFAFA_REDIS_DB`, `FUFUFAFA_REDIS_PASSWORD` | `localhost`, `6379`, `0` | |
| `FUFUFAFA_CELERY_BROKER_URL`, `FUFUFAFA_CELERY_RESULT_BACKEND` | Redis | |

## AWS permissions

The managed policy `SecurityAudit` covers most checks. In addition:

| Permission | For |
|---|---|
| `iam:SimulatePrincipalPolicy` | `--validate` |
| `ec2:GetManagedPrefixListEntries` | Security groups that use prefix lists |
| `organizations:DescribeOrganization`, `organizations:ListPoliciesForTarget`, `organizations:DescribePolicy`, `organizations:ListParents` | Service control policies. Only the management account and delegated administrators may read them |

FuFuFaFa only reads. To scan several accounts, run it once for each profile or role.
