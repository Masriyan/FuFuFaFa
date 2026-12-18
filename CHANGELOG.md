# Changelog

All notable changes to FuFuFaFa will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
