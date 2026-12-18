<p align="center">
  <img src="assets/banner.png" alt="FuFuFaFa Banner" width="100%"/>
</p>

# 🛡️ FuFuFaFa Framework

<p align="center">
  <a href="https://github.com/Masriyan/FuFuFaFa/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/Masriyan/FuFuFaFa?style=for-the-badge&color=blue" alt="License">
  </a>
  <a href="https://github.com/Masriyan/FuFuFaFa/commits/main">
    <img src="https://img.shields.io/github/last-commit/Masriyan/FuFuFaFa?style=for-the-badge&color=green" alt="Last Commit">
  </a>
  <a href="https://github.com/Masriyan/FuFuFaFa/issues">
    <img src="https://img.shields.io/github/issues/Masriyan/FuFuFaFa?style=for-the-badge&color=orange" alt="Issues">
  </a>
  <a href="https://github.com/Masriyan/FuFuFaFa/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Masriyan/FuFuFaFa/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI">
  </a>
  <a href="https://www.python.org/">
    <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  </a>
</p>

<p align="center">
  <strong>Framework for Unified Flaw & Fault Auditing</strong>
  <br>
  An AWS cloud security audit tool that makes security auditing <i>so easy, you can do it even when you're sleepy!</i> 😴
</p>

<p align="center">
  <a href="#-key-features">Key Features</a> •
  <a href="#-installation">Installation</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="HOW_TO_USE.md">How to Use</a> •
  <a href="#-usage-guide">Commands</a> •
  <a href="#-cicd">CI/CD</a> •
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## 🌟 Key Features

| | |
|---|---|
| 🔐 **Secrets** | Files, git history of all branches, and git URLs. Built-in patterns, 83 YAML rules (cloud, AI, DevOps, payments including Midtrans and Xendit), and entropy analysis. Secrets are masked in all results |
| ☁️ **AWS** | Read-only checks for S3, IAM, EC2, RDS, Lambda, VPC, CloudTrail, KMS and GuardDuty in all enabled regions |
| 👤 **IAM** | Privilege escalation paths across users, groups and roles, risky trust policies, unused roles. Optional check with the IAM policy simulator. Graph export to Mermaid, Graphviz, JSON and Cypher |
| 🧭 **Attack paths** | Chains from the internet over EC2, Lambda, roles and policies to administrator access, S3 or RDS, with evidence and confidence for every step |
| 📜 **IaC** | Terraform, CloudFormation, Serverless and Kubernetes, using Checkov |
| 📦 **Containers** | Dockerfiles and Kubernetes manifests; images with Trivy |
| 📄 **Reports** | JSON, Markdown, HTML and SARIF. Findings are mapped to CIS AWS Foundations v5.0.0 and to selected controls of PCI DSS, NIST, ISO 27001, SOC 2 and the AWS Well-Architected Framework |

**Unknown is not clean.** If a check cannot run, for example because a permission is missing, the scan is marked as incomplete and exits with code 2.

---

## 🚀 Installation

You need Python 3.10 or newer, and git.

```bash
git clone https://github.com/Masriyan/FuFuFaFa.git
cd FuFuFaFa
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install ".[iac]"
```

| Extra | Adds |
|---|---|
| (none) | Secret, cloud, IAM and container scans |
| `iac` | Checkov, for `iac scan` |
| `db` | PostgreSQL driver, for `--save` and `history` |
| `worker` | Celery and Redis, for background scans |
| `all` | All of the above |

Image scans also need [Trivy](https://trivy.dev).

---

## ⚡ Quick Start

```bash
fufufafa secret scan ./your-project
fufufafa cloud scan my-aws-profile
fufufafa --help
```

**New here?** [HOW_TO_USE.md](HOW_TO_USE.md) goes through it step by step, and explains the common errors with their solutions.

---

## 📖 Usage Guide

### 🔐 Secrets

```bash
fufufafa secret scan ./repo                                # files and git history
fufufafa secret scan ./repo --no-history --exclude "docs/*"
fufufafa secret scan https://github.com/org/repo           # private: set FUFUFAFA_GIT_TOKEN (GitHub only by default)
fufufafa secret scan ./repo --rules ./my-rules.yaml        # add your own rules
```

To skip a false positive, add a `fufufafa:ignore` comment to the line. To skip files, list globs in `.fufufafaignore` at the root of the scanned directory. Neither is used for git URLs, or with `--no-ignores`. Use that option for code of somebody else. [rules/README.md](rules/README.md) explains the rule format.

### ☁️ AWS

```bash
fufufafa cloud scan my-profile --regions us-east-1,ap-southeast-3
fufufafa cloud scan --services s3,ec2,iam
fufufafa cloud scan --compliance cis-aws --report html
```

The AWS managed policy `SecurityAudit` covers most checks. Only controls that FuFuFaFa can check are assessed, so this does not replace a full audit. [docs/COMPLIANCE.md](docs/COMPLIANCE.md) lists the frameworks and explains when a control passes.

### 🧭 Attack paths

```bash
fufufafa cloud attack-paths my-profile
fufufafa cloud attack-paths --validate --graph paths.mmd
```

The paths are derived from the configuration and name the evidence that is missing. They are not tested attacks. Nothing in the account is changed or attacked.

### 👤 IAM

```bash
fufufafa iam analyze my-profile
fufufafa iam analyze --validate           # confirm each step with the IAM policy simulator
fufufafa iam analyze --graph iam.mmd      # or .dot, .json, .cypher (Neo4j)
```

Paths are calculated from identity policies, permissions boundaries, role trust policies and, where they can be read, service control policies. A path that depends on an unknown condition, such as the source address, is reported as high instead of critical.

### 📜 Infrastructure as Code

```bash
fufufafa iac scan ./terraform
fufufafa iac scan ./k8s --framework kubernetes --skip CKV_K8S_43
```

A `.checkov.yaml` in the scanned project is ignored, because it can run code and switch checks off. Pass a file you trust with `--checkov-config`.

### 📦 Containers

```bash
fufufafa container scan ./deploy          # Dockerfiles and Kubernetes manifests
fufufafa container scan nginx:1.27        # image, needs Trivy
```

### Options for every scan

| Option | Meaning |
|---|---|
| `--json` | Print the result to stdout. Messages go to stderr |
| `-o FILE` | Write the result as JSON. `fufufafa report FILE -f html` converts it later |
| `--report FORMATS` | Write `json`, `markdown`, `html` or `sarif` files to `--report-dir` (default `./reports`) |
| `--fail-on SEVERITY` | `critical`, `high` (default), `medium`, `low`, `info` or `never` |
| `--write-baseline FILE` | Accept all current findings, for a limited time with `--baseline-days N` |
| `--baseline FILE` | Report only findings that are not accepted |
| `--save` | Save to the database. `fufufafa history` lists saved scans |
| `--notify` | Send a summary to Slack, Teams, Discord, PagerDuty or any webhook |

| Exit code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Error, or the scan is incomplete |

More: [how to use](HOW_TO_USE.md) · [commands](docs/CLI.md) · [settings and AWS permissions](docs/CONFIGURATION.md) · [troubleshooting](docs/TROUBLESHOOTING.md) · [benchmarks](docs/BENCHMARKS.md)

Settings come from `FUFUFAFA_*` variables or a `.env` file; see [.env.example](.env.example).

---

## 🔁 CI/CD

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0  # the whole history
  - uses: actions/setup-python@v5
    with:
      python-version: "3.13"
  - run: pip install git+https://github.com/Masriyan/FuFuFaFa.git
  - run: fufufafa secret scan . --report sarif --report-dir out
    env:
      FUFUFAFA_ENV_FILE: ""  # do not read settings from the scanned code
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: out
```

For an existing project, run `fufufafa secret scan . --write-baseline baseline.json` once, commit the file, and use `--baseline baseline.json` in CI. The baseline holds hashes and a 12-bit check value for each secret, not the secrets.

---

## 🐳 Docker

```bash
docker build -t fufufafa .
docker run --rm -v "$PWD:/work:ro" fufufafa secret scan /work
```

`docker compose up -d` starts PostgreSQL, Redis and a Celery worker. They are only needed for `--save`, `history` and background scans. Set `FUFUFAFA_POSTGRES_PASSWORD` in `.env` first.

---

## 🏗️ Architecture

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the result format, the IAM model and the attack path graph, and what they do not cover.

---

## 🤝 Community & Support

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

- **Something does not work?** See the [common errors](HOW_TO_USE.md#common-errors-and-how-to-solve-them)
- **Question?** Ask in the [Discussions](https://github.com/Masriyan/FuFuFaFa/discussions)
- **Found a bug?** Open an [Issue](https://github.com/Masriyan/FuFuFaFa/issues)
- **Security concern?** See [SECURITY.md](SECURITY.md)
- **Code of Conduct:** see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

---

<p align="center">
  Made with ❤️ and ☕ by the FuFuFaFa Team
</p>
