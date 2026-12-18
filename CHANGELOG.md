# Changelog

All notable changes to FuFuFaFa will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

[docs/ASSESSMENT.md](docs/ASSESSMENT.md) describes each defect of 0.3.0, [docs/BENCHMARKS.md](docs/BENCHMARKS.md) the measurements.

### Upgrade notes
- **A `.checkov.yaml` in the scanned project is no longer used.** Pass a trusted file with `--checkov-config`. `FUFUFAFA_IAC_CUSTOM_RULES_PATH` is refused in `.env`.
- `.trivyignore` and `trivy.yaml` in the current directory are no longer used. Use a baseline.
- `FUFUFAFA_GIT_TOKEN` is sent to `github.com` only. Set `FUFUFAFA_GIT_TOKEN_HOST` for another host.
- The compliance status `NOT ASSESSED` is now `NOT_ASSESSED`, and `NOT_APPLICABLE` and `ERROR` are new. Controls that passed before may be `NOT_ASSESSED`, for example with `--regions`.
- `FUFUFAFA_POSTGRES_PASSWORD` has no default value.
- A crash exits with code 2. It was 1, which means "findings".
- Existing baselines still work. Write them again to detect replaced secrets and to bind them to an AWS account. Some findings have changed rule or severity and are reported once more.
- Checkov 3.2.459 or newer is needed for `iac scan`, and Typer 0.16 or newer for the program.
- `.fufufafaignore` and `fufufafa:ignore` are not used when a git URL is scanned, because they belong to the author of that repository. `--ignores` turns them on.
- A role that trusts `*` only inside an organization or account is no longer reported. A condition that does not limit the caller, such as `aws:SecureTransport`, no longer hides a cross-account trust.
- `--write-baseline` removes an entry only if the new scan was complete and covered at least as much as the old one.
- Findings for S3 buckets and the root user in GovCloud and China have a corrected ARN, so they are reported once more.
- `cloud scan` and `cloud attack-paths` need `ec2:GetManagedPrefixListEntries` if a security group uses a prefix list.

### Known issues
- Checkov requires a version of `asteval` with a known sandbox escape. Scan untrusted IaC in a container, see [SECURITY.md](SECURITY.md).

### Security
- A `.git/config` in the scanned directory could run programs (`core.fsmonitor`, or the remote of a partial clone)
- Other passwords on the line of a found secret were written to the results
- A scanned repository could hide its secrets with ignore comments or files without any notice. The result now says what was hidden, and `--no-ignores` shows it
- Scanning a repository with a prepared `.checkov.yaml` ran code from that repository, and could hide findings
- The git token was sent to any host in a git URL, was visible in the process list and was stored in the clone
- `.env` in the current directory could run code through the Checkov settings
- Settings of FuFuFaFa are no longer passed to Checkov and Trivy, and AWS and GitHub credentials in the environment no longer to Checkov

### Added
- `fufufafa cloud attack-paths`: chains from the internet to administrator access or data
- `iam analyze --validate`: each step is checked with the IAM policy simulator
- IAM analysis: service control policies, conditions, policy variables, trust policies with `Deny` and `NotPrincipal`, GovCloud and China, and new methods: join a group, change an assumable role, activate an old policy version, pass a role to Data Pipeline or Bedrock AgentCore
- Findings have `finding_id`, `category`, `account_id`, `region`, `impact`, `evidence`, `references`, `status`, `first_seen` and `last_seen`. Reports show confidence and evidence
- Baselines with expiry date and reason (`--baseline-days`). Accepted findings are listed under `suppressed`
- Compliance: NIST SP 800-53, NIST CSF, ISO 27001, SOC 2 and AWS Well-Architected, as mappings only; reason, evidence and remediation for each control
- Errors say why (`kind`) and in which `regions`
- `secret scan --ignores/--no-ignores`
- Security groups that are open through a prefix list
- `FUFUFAFA_AWS_EXTERNAL_ID`, `FUFUFAFA_ENV_FILE`
- Secrets in JDBC URLs, PHP constants, XML settings and `curl -u`; UTF-16 files without a byte order mark; `.vscode` and `.idea`
- End-of-life operating systems in images (`IMAGE-OS-END-OF-LIFE`); scripts run with `bash <(curl ...)`
- Benchmarks for accuracy and performance; dependency audit, SBOM and image build in CI; documentation in `docs/`

### Fixed
- Trust policies: `Deny` for callers outside the organization was ignored, and any condition at all counted as a limit
- A GitHub OIDC provider was recognised by a part of its name, so other hosts matched too
- Escalation paths through policies owned by AWS were reported in GovCloud and China
- Attack paths ignored S3 Block Public Access and public ACLs, and showed a short conditional path instead of a longer certain one
- Lambda functions with a URL that is limited to an organization were reported as public
- A scan of fewer services, regions or files reported the rest as fixed
- Service control policies that could not be read because of throttling were not an error
- Account, region, impact and evidence were not saved to the database
- Secret scans of long lines and attack paths in accounts with many roles took time that grew with the square of the size
- A replaced key hid the old one in the git history, and was accepted by the baseline of the old one
- A baseline of one AWS account hid findings of another
- CIS controls passed although only some regions were scanned, the account had no such resource, the trail recorded no management events, or the result came from `iam analyze`
- Shown as clean: Lambda variables that could not be decrypted, unreadable directories, images in which Trivy recognised nothing
- One KMS key, trail or malformed manifest that could not be read stopped the check of all others
- False escalation paths: trust policy `Deny`, `iam:PassedToService` and permissions boundaries were ignored
- Not reported: GitHub OIDC subjects such as `repo:*/*:*`, and security groups for `0.0.0.0/1`
- Protocols without ports, and UDP port 22, were reported as open SSH
- S3 buckets with a TLS policy for one action or prefix counted as protected
- Scans with an assumed role failed after one hour
- The clone of a private repository could open a password dialog and wait forever
- `sha256=...` hashes, as in Python `RECORD` files, and public SSH keys were reported as secrets

### Changed
- IAM analysis of 800 identities takes 0.2 s instead of 4 s

---

## [0.3.0] - 2026-12-18

### Upgrade notes
- Python 3.10 or newer is required. Earlier versions claimed 3.9, but never worked on it.
- Exit code 2 now means "error or incomplete scan". An incomplete scan is no longer shown as clean.
- Checkov, the database driver and Celery are optional: `pip install ".[all]"` installs everything, `[iac]`, `[db]` and `[worker]` one part.
- The database tables are new. Older versions never saved anything in theirs, so the old tables can be dropped.
- Neo4j is no longer used or needed. Export the IAM graph with `--graph file.cypher` to load it into Neo4j yourself.

### Added
- `fufufafa container scan`: Dockerfiles, Kubernetes manifests, and images with Trivy
- `fufufafa rules list` and `rules validate`, `fufufafa report`, `fufufafa history`
- Options for all scans: `--json`, `--report` (JSON, Markdown, HTML, SARIF), `--fail-on`, `--baseline`, `--write-baseline`, `--save`, `--notify`; `--compliance` (CIS AWS v5.0.0, selected PCI DSS v4.0.1 requirements) for secret and cloud scans
- Secret scan: 83 YAML rules that are now really used, single files, git URLs, all branches, `--rules`, `--exclude`, `.fufufafaignore`, and `fufufafa:ignore` comments
- Cloud scan: KMS and GuardDuty; public S3 policies and ACLs, TLS-only buckets, public AMIs and snapshots, IMDSv1, EBS default encryption, default security groups, root access keys, unused credentials, secrets in Lambda variables, public Lambda functions, stopped CloudTrail trails
- IAM analysis: privilege escalation paths through several identities, unused roles, GitHub OIDC trust, graph export to JSON, Graphviz, Mermaid and Cypher
- `.gitignore`, CI workflow, pre-commit configuration, `.env.example`

### Fixed
- `iam analyze` always failed with a `TypeError`
- The IaC scan crashed on every finding when Checkov reported no severity, and showed Checkov failures as clean
- `rules/custom_secrets.yaml` was invalid YAML, so no rule was loaded
- Secrets were written in plain text to the results, in the `line_content` field
- Scanning a single file always reported "no issues"
- Files were skipped when any parent directory contained `build` or `dist`; `.github/` was always skipped
- Buckets without a public access block were never reported, and security groups open on all ports were only medium
- IAM trust policies with `"Principal": "*"` crashed the analysis
- Text from scanned systems could inject HTML into reports
- The Celery IaC task imported a class that does not exist, and the Celery container did not start
- The Docker image did not build, because files needed by the build were not copied

### Changed
- Findings have a stable `fingerprint` that does not depend on line numbers
- Failed checks are listed under `errors`, and the result status is then `partial`
- Report and result files are readable by their owner only
- The Docker image runs as an unprivileged user. Compose binds its ports to 127.0.0.1 and has no default password

### Removed
- Neo4j settings and service; unused modules and dependencies (`python-magic`, `anyio`, `alembic`, `psycopg2`)

---

## [0.2.0] - 2026-01-20

### Fixed
- **Critical**: Resolved test failures caused by missing `pydantic_settings` module import
- **Python 3.12+ Compatibility**: Replaced deprecated `datetime.utcnow()` with timezone-aware `datetime.now(timezone.utc)` in `base.py` and `iac/scanner.py`
- **Class Name Typo**: Renamed `IaCSCanner` to `IaCScanner` for consistency across all modules
- **Mutable Default Argument**: Fixed dataclass mutable default issue in `SecretPattern` class
- **Memory Leak Prevention**: Changed `ThreadPoolExecutor.shutdown(wait=False)` to `wait=True` in secret scanner
- **Pytest Configuration**: Updated deprecated `asyncio_mode` to `asyncio_default_fixture_loop_scope` for pytest-asyncio 0.23+

### Added
- MIT `LICENSE` file (as referenced in pyproject.toml)
- This `CHANGELOG.md` file to track project changes

### Changed
- Updated version from 0.1.0 to 0.2.0

---

## [0.1.0] - 2026-01-15

### Added
- **🔐 Secret Scanner**: Pattern-based detection with 50+ regex rules for AWS keys, GitHub tokens, private keys, API credentials, and more
- **☁️ AWS Cloud Scanner**: Parallel multi-region scanning for S3, EC2, IAM, RDS, Lambda, VPC misconfigurations
- **📜 IaC Scanner**: Checkov-powered scanning for Terraform, CloudFormation, Serverless, and Kubernetes
- **👤 IAM Analyzer**: Neo4j graph-based privilege escalation path detection
- **🔄 Parallel Processing**: Async/await architecture with concurrent region and file scanning
- **📊 Rich CLI**: Beautiful command-line interface using Typer and Rich
- **🗄️ Database Support**: PostgreSQL for persistence, Neo4j for IAM graphs, Redis for caching
- **📈 Progress Tracking**: Real-time progress bars with ETA estimation
- **🔧 Configuration**: Pydantic-based settings with environment variable support
- **🐳 Docker Support**: docker-compose.yaml for one-command infrastructure setup

### Technical Stack
- Python 3.9+ with full type hints
- Async/await throughout with asyncio
- boto3 for AWS API integration
- Checkov for IaC security scanning
- GitPython for repository history scanning
- Shannon entropy analysis for secret detection
- Rich progress bars and styled console output

---

## Timeline

| Date | Milestone |
|------|-----------|
| 2026-12-18 | v0.3.0 - Working rules, container scanner, reports, and many fixes |
| 2026-01-20 | v0.2.0 - Bug fixes and quality improvements |
| 2026-01-15 | v0.1.0 - Initial release with core scanning features |
| 2026-01-10 | Project structure and architecture design |
| 2026-01-05 | Project inception |
