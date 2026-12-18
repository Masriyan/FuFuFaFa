# Security Policy

## Supported Versions

Only the latest release gets security fixes.

## Reporting a Vulnerability

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/Masriyan/FuFuFaFa/security/advisories/new) on GitHub and include:

- what an attacker can do, and what they need for it
- steps to reproduce the problem
- the version (`fufufafa --version`)

Never include real credentials. If a scan output is needed, check it first.

## Using FuFuFaFa Safely

- **Permissions:** scans only read. The AWS managed policy `SecurityAudit` covers most checks. A missing permission is listed as an incomplete check.
- **Reports are sensitive.** Secrets are masked, but reports still describe your weaknesses. Files are created with mode 0600; do not commit them.
- **`.env` is read from the current directory.** Do not run FuFuFaFa inside a directory you do not trust. Pass the path as an argument instead.
- **Custom Checkov checks are code.** `FUFUFAFA_IAC_CUSTOM_RULES_PATH` runs the Python files in that directory.
- **A clean result is not proof.** It means that the checks that ran found nothing.
- **Found a real secret?** Revoke it first. Removing it from the code is not enough, because it stays in the git history.
