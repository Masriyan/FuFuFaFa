# Security Policy

## Supported Versions

| Version | Security fixes |
|---|---|
| 0.4.x | Yes |
| 0.3.x and older | No. Please update |

## Reporting a Vulnerability

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/Masriyan/FuFuFaFa/security/advisories/new) on GitHub and include:

- what an attacker can do, and what they need for it
- steps to reproduce the problem
- the version (`fufufafa --version`)

Never include real credentials. If a scan output is needed, check it first.

## Using FuFuFaFa Safely

- **Permissions:** scans only read. The AWS managed policy `SecurityAudit` covers most checks. A missing permission is listed as an incomplete check. `--validate` also needs `iam:SimulatePrincipalPolicy`.
- **Reports are sensitive.** Secrets are masked, but reports still describe your weaknesses. Files are created with mode 0600; do not commit them.
- **`.env` is read from the current directory.** In a directory you do not trust, set `FUFUFAFA_ENV_FILE=` (empty) so that no file is read.
- **Custom Checkov checks are code.** `FUFUFAFA_IAC_CUSTOM_RULES_PATH` and `--checkov-config` can run Python files. The setting is refused in `.env`, and a `.checkov.yaml` in the scanned project is not used.
- **Scan untrusted IaC in a container.** Checkov evaluates expressions from the files. Checkov 3.4.15 requires `asteval` 1.0.6, which has a known sandbox escape ([GHSA-9w56-46f6-3qhx](https://github.com/advisories/GHSA-9w56-46f6-3qhx)), so a prepared Terraform file may be able to run code. FuFuFaFa cannot fix this, but passes no AWS or GitHub variables to Checkov. Files in your home directory stay readable, so use: `docker run --rm --network none -v "$PWD:/work:ro" fufufafa iac scan /work`
- **Code of somebody else:** use `fufufafa secret scan DIR --no-ignores`, or its author decides what you see. Programs named in its `.git/config` are not started by FuFuFaFa. Your own `git status` in that directory does start them.
- **The git token goes to one host.** Set `FUFUFAFA_GIT_TOKEN_HOST` if it is not `github.com`. The token is never part of a URL or a command line.
- **Baselines** hold fingerprints and, for secrets, a check value of 12 bits. It shows that a secret was replaced, but cannot confirm a guess.
- **Attack paths are not exploits.** They are derived from configuration. Nothing is attacked, and `--validate` only calls the read-only IAM policy simulator.
- **A clean result is not proof.** It means that the checks that ran found nothing.
- **Found a real secret?** Revoke it first. Removing it from the code is not enough, because it stays in the git history.
