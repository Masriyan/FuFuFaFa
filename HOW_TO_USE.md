# How to use FuFuFaFa

A step-by-step guide, from the installation to the first clean report. [Common errors](#common-errors-and-how-to-solve-them) are at the end.

1. [Install](#1-install)
2. [Find secrets](#2-find-secrets)
3. [Connect to AWS](#3-connect-to-aws)
4. [Scan an AWS account](#4-scan-an-aws-account)
5. [Scan IaC and containers](#5-scan-iac-and-containers)
6. [Read the result](#6-read-the-result)
7. [Write a report](#7-write-a-report)
8. [Accept known findings](#8-accept-known-findings)
9. [Run it in CI or Docker](#9-run-it-in-ci-or-docker)
10. [Common errors and how to solve them](#common-errors-and-how-to-solve-them)

## 1. Install

You need Python 3.10 or newer, and git.

```bash
git clone https://github.com/Masriyan/FuFuFaFa.git
cd FuFuFaFa
python3 -m venv .venv
source .venv/bin/activate      # Windows: python -m venv .venv, then .venv\Scripts\activate
pip install ".[iac]"
fufufafa --version
```

Activate the virtual environment again in every new terminal. Without `[iac]` everything works except `iac scan`. Image scans need [Trivy](https://trivy.dev).

To update, run `git pull` and the `pip install` command again.

## 2. Find secrets

This needs no AWS account, so it is a good first test.

```bash
fufufafa secret scan ./my-project                  # files and git history
fufufafa secret scan ./my-project --no-history     # files only, faster
fufufafa secret scan https://github.com/org/repo   # clones it into a temporary directory
```

**Found a real secret? Revoke it first.** Deleting the line is not enough, because the secret stays in the git history.

For a false positive, add the comment `fufufafa:ignore` to the line, or list files in `.fufufafaignore`:

```text
tests/fixtures/
*.lock
```

For code of somebody else, add `--no-ignores`. Otherwise its author decides what you see.

## 3. Connect to AWS

FuFuFaFa uses the same credentials as the AWS CLI. It only reads.

1. Give the user or role the AWS managed policy `SecurityAudit`.
2. Set up a profile, for example with `aws configure sso --profile audit`.
3. Check it: `aws sts get-caller-identity --profile audit`. If this fails, FuFuFaFa fails too.

[docs/CONFIGURATION.md](docs/CONFIGURATION.md#aws-permissions) lists the few permissions that `SecurityAudit` may not cover.

## 4. Scan an AWS account

```bash
fufufafa cloud scan audit                                 # everything, all enabled regions
fufufafa cloud scan audit --regions ap-southeast-3 --services s3,ec2
fufufafa iam analyze audit                                # who can become administrator?
fufufafa cloud attack-paths audit                         # ways in from the internet
fufufafa cloud scan audit --compliance cis-aws,iso-27001  # controls of a standard
```

Start with one region and a few services. It is faster, and shows at once whether the permissions are right.

## 5. Scan IaC and containers

```bash
fufufafa iac scan ./terraform
fufufafa container scan ./deploy       # Dockerfiles and Kubernetes manifests
fufufafa container scan nginx:1.27     # an image, with Trivy
```

Scan IaC that you do not trust [in a container](#9-run-it-in-ci-or-docker). [SECURITY.md](SECURITY.md) explains why.

## 6. Read the result

| Exit code | Meaning | What to do |
|---|---|---|
| 0 | Nothing at or above `--fail-on` (default: `high`) | Look at lower findings when you have time |
| 1 | Findings | Fix `critical` first, then `high` |
| 2 | Error, or a check could not run | Read the message. **The result is not clean, it is unknown** |

Each finding has a severity, a confidence, the place, and a suggestion. A low confidence means: check it by hand first.

`cloud attack-paths` and `iam analyze` report what the configuration allows. They are not tested attacks.

## 7. Write a report

```bash
fufufafa cloud scan audit --report html,markdown --report-dir ./reports
fufufafa cloud scan audit --output result.json       # keep the raw result
fufufafa report result.json --format html            # convert it later
```

Reports describe your weaknesses. Do not commit them.

## 8. Accept known findings

An existing project often starts with many findings. Accept them once, then look only at new ones:

```bash
fufufafa secret scan . --write-baseline baseline.json --baseline-days 90
fufufafa secret scan . --baseline baseline.json
```

After 90 days they are reported again. Use one file for each target and each AWS account. [docs/CLI.md](docs/CLI.md#baselines) has the details.

## 9. Run it in CI or Docker

[README.md](README.md#-cicd) has a complete GitHub Actions example.

```bash
docker build -t fufufafa .
docker run --rm -v "$PWD:/work:ro" fufufafa secret scan /work
docker run --rm --network none -v "$PWD:/work:ro" fufufafa iac scan /work
```

For AWS, pass temporary credentials. The program runs as user 10001 in the container, which cannot read your `~/.aws`:

```bash
eval "$(aws configure export-credentials --profile audit --format env)"
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN fufufafa cloud scan --json > result.json
```

On Fedora, RHEL and other systems with SELinux, write `:ro,Z` instead of `:ro`. Do this only for a project directory, never for your home directory, because it changes the labels of the files.

---

## Common errors and how to solve them

Run the command again with `--debug` in front for more information: `fufufafa --debug secret scan .`

### Installation

| Message | Cause | Solution |
|---|---|---|
| `fufufafa: command not found` | The virtual environment is not active | `source .venv/bin/activate` in the FuFuFaFa folder |
| `error: externally-managed-environment` | `pip` was run outside of a virtual environment | Follow [step 1](#1-install). Do not use `sudo pip` |
| `requires a different Python` | Python is older than 3.10 | Install a newer one, then create `.venv` again with it, such as `python3.12 -m venv .venv` |
| `No matching distribution found for fufufafa` | It is not on PyPI | Install it from the cloned folder |
| `Checkov is not installed` | The extra `iac` is missing | `pip install ".[iac]"` in the FuFuFaFa folder |
| `Trivy is needed to scan images` | Trivy is not installed, or not in `PATH` | Install it from [trivy.dev](https://trivy.dev) and check `trivy --version` |
| `Python module sqlalchemy is missing` | `--save` and `history` need an extra | `pip install ".[all]"` in the FuFuFaFa folder |

### AWS

| Message | Cause | Solution |
|---|---|---|
| `Unable to locate credentials` | No credentials, or the wrong profile | Name the profile: `fufufafa cloud scan audit`. See [step 3](#3-connect-to-aws) |
| `The config profile (NAME) could not be found` | A spelling mistake, or the profile does not exist | `aws configure list-profiles` shows all names |
| `InvalidClientTokenId` | The access key is wrong, deleted or disabled | Check `aws sts get-caller-identity --profile audit`. Environment variables such as `AWS_ACCESS_KEY_ID` may hold an old key: `unset` them |
| `ExpiredToken`, or a message that the SSO session has expired | The temporary credentials are too old | `aws sso login --profile audit`, or get new ones |
| `AccessDenied` or `UnauthorizedOperation` in the list of checks | A permission is missing. The other checks did run | Attach `SecurityAudit`. If it is there, an organization may forbid the call |
| `OptInRequired`, or errors in one region only | The region is not enabled, or forbidden | Choose regions: `--regions ap-southeast-1,ap-southeast-3` |
| `Failed to list regions` | `ec2:DescribeRegions` is missing | Pass `--regions` |
| `Failed to assume role` | The trust policy does not allow you, or it requires an external ID | Check `FUFUFAFA_AWS_ASSUME_ROLE_ARN` and `FUFUFAFA_AWS_EXTERNAL_ID` |

### Scans

| Message | Cause | Solution |
|---|---|---|
| `Target path does not exist` | A wrong path | Check it with `ls`. Put paths with spaces in quotes |
| `Failed to clone ... (git exit code 128)` | A wrong URL, no network, or a private repository | For a private one, set `FUFUFAFA_GIT_TOKEN`. If it is not on github.com, also set `FUFUFAFA_GIT_TOKEN_HOST` |
| `File larger than the size limit was not scanned` | The limit is 10 MB | Raise `FUFUFAFA_SECRET_MAX_FILE_SIZE_MB`, or skip the file: `--exclude "*.log"` |
| `Only the newest 1000 commits were scanned` | The history is longer | `--max-commits 20000` |
| `Shallow clone: older commits are not available` | Only a part of the history was cloned | `git fetch --unshallow`. In GitHub Actions: `fetch-depth: 0` |
| `The git history was not scanned. Scan the root of the repository instead` | The target is a subdirectory | Scan the root, or use `--no-history` |
| `detected dubious ownership`, with a `safe.directory` command | The repository belongs to another user | If you trust it, run the command that the message shows |
| `File not readable: Permission denied` | Your user may not read the file | Change the permissions, or skip it with `--exclude`. In Docker, the program runs as user 10001 |
| `No infrastructure code was found in the target` | No Terraform, CloudFormation or Kubernetes files there | Check the path, or try without `--framework` |
| `A manifest is not valid YAML (a Helm template?)` | Helm templates are not YAML yet | Render them first with `helm template`, and scan the output |
| `Checkov did not finish within 3600 seconds` | A very large project | Scan one directory at a time, or raise `FUFUFAFA_SCAN_TIMEOUT` |

### Settings, database and notifications

| Message | Cause | Solution |
|---|---|---|
| `Invalid configuration: ...` | A wrong value in `.env` or the environment | The message names the setting. `fufufafa config` shows the rest |
| `FUFUFAFA_IAC_CUSTOM_RULES_PATH runs code` | This setting is refused in `.env` | Set it in the real environment |
| `Database error: OSError. Is the database running?` | `--save` and `history` need PostgreSQL. The scan itself is finished | Set `FUFUFAFA_POSTGRES_PASSWORD` in `.env` and run `docker compose up -d postgres`. Without a database, use `--output result.json` |
| `Set FUFUFAFA_WEBHOOK_URL to use --notify` | No webhook is set | Set the URL and `FUFUFAFA_WEBHOOK_TYPE` |
| `Baseline ... belongs to AWS account ...` | The baseline is from another account | Use one file for each account |
| `Cannot read baseline` | A wrong path, or the file is damaged | Create it first with `--write-baseline` |

### It works, but the result is strange

| What you see | Why | Solution |
|---|---|---|
| Exit code 2, but no findings | A check could not run | Read the list under "The scan is incomplete" |
| CI fails, although the findings are known | The exit code is 1 | Use a [baseline](#8-accept-known-findings), or `--fail-on critical` |
| Too many `SECRET-HIGH-ENTROPY` findings | Random-looking text, such as hashes | `--no-entropy`, or `--entropy 5.0` |
| A known secret is not found | The format is unknown, or a file is ignored | Try `--no-ignores`, or write a rule: [rules/README.md](rules/README.md) |
| A control is `NOT_ASSESSED` | Not every region or service was scanned | Scan without `--regions` and `--services` |

Is your problem not here? See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md), ask in the [Discussions](https://github.com/Masriyan/FuFuFaFa/discussions), or open an [issue](https://github.com/Masriyan/FuFuFaFa/issues). Remove account numbers, names and secrets from the output first.
