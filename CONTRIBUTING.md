# Contributing to FuFuFaFa

First off, thank you for considering contributing to **FuFuFaFa**! 🎉 Your contributions help make cloud security auditing accessible to everyone.

## 📋 Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [How to Contribute](#how-to-contribute)
- [Pull Request Process](#pull-request-process)
- [Coding Standards](#coding-standards)
- [Testing Guidelines](#testing-guidelines)

---

## 📜 Code of Conduct

This project adheres to the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior to the maintainers.

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.10+**
- **Docker & Docker Compose** (optional: only to work on the database or the worker)
- **Git** for version control
- No AWS account is needed. The tests use [moto](https://docs.getmoto.org/)

### Development Setup

```bash
# 1. Fork and clone the repository
git clone https://github.com/Masriyan/FuFuFaFa.git
cd FuFuFaFa

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# 3. Install development dependencies
pip install -e ".[dev]"

# 4. Install pre-commit hooks
pre-commit install

# 5. Verify your setup
pytest
```

---

## 🤝 How to Contribute

### Reporting Bugs

Before creating a bug report, please check existing issues to avoid duplicates.

**When reporting a bug, include:**
- Your operating system and Python version
- Steps to reproduce the issue
- Expected vs actual behavior
- Error messages and stack traces
- Screenshots if applicable

### Suggesting Features

Feature requests are welcome! Please provide:
- A clear description of the feature
- The problem it solves
- Example use cases
- Any potential implementation ideas

### Contributing Code

1. **Find an issue** to work on, or create a new one
2. **Comment on the issue** to let others know you're working on it
3. **Fork the repository** and create your branch
4. **Make your changes** following our coding standards
5. **Write tests** for your changes
6. **Submit a pull request**

---

## 📤 Pull Request Process

### Before Submitting

- [ ] Update documentation if needed
- [ ] Add tests for new functionality
- [ ] Ensure all tests pass (`pytest`)
- [ ] Run code formatters (`black`, `isort`)
- [ ] Run type checker (`mypy src/`)
- [ ] Run linter (`flake8 src/`)

### PR Guidelines

1. **Use a clear, descriptive title**
2. **Reference related issues** using `Fixes #123` or `Closes #123`
3. **Provide a detailed description** of your changes
4. **Include screenshots** for UI changes
5. **Keep PRs focused** - one feature/fix per PR

### Review Process

1. Maintainers will review your PR
2. Address any requested changes
3. Once approved, your PR will be merged
4. Celebrate! 🎉

---

## 📝 Coding Standards

### Python Style

We use the following tools to maintain code quality:

| Tool | Purpose | Command |
|------|---------|---------|
| **Black** | Code formatting | `black src/ tests/ benchmarks/` |
| **isort** | Import sorting | `isort src/ tests/ benchmarks/` |
| **flake8** | Linting | `flake8 src/` |
| **mypy** | Type checking | `mypy src/` |

### Code Guidelines

```python
# ✅ Good - Type hints and docstrings
def scan_bucket(bucket_name: str, region: str = "us-east-1") -> dict:
    """
    Scan an S3 bucket for security misconfigurations.
    
    Args:
        bucket_name: Name of the S3 bucket to scan
        region: AWS region where the bucket is located
        
    Returns:
        Dictionary containing scan results with findings
    """
    ...

# ❌ Bad - No type hints or documentation
def scan_bucket(bucket_name, region="us-east-1"):
    ...
```

### Commit Messages

Use clear, descriptive commit messages:

```
feat: add support for CloudWatch Logs scanning
fix: resolve false positive in S3 public access detection
docs: update installation instructions for Windows
test: add unit tests for IAM analyzer module
refactor: simplify secret pattern matching logic
```

---

## 🧪 Testing Guidelines

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage report
pytest --cov=src --cov-report=html

# Run specific test file
pytest tests/unit/test_secret_scanner.py -v

# Run tests matching a pattern
pytest -k "test_s3"
```

### Writing Tests

```python
from tests.samples import aws_key_id


def test_key_in_code():
    findings = detect(f'key = "{aws_key_id()}"')
    assert [f.severity.value for f in findings] == ["critical"]
```

- **Never write a realistic token in a file**, not even a fake one. GitHub push protection blocks it. Build it at run time, as in `tests/samples.py`.
- Every rule in `rules/*.yaml` needs a sample in `tests/samples.py`. A test fails if one is missing.
- Test the corrected version too: a check must stay quiet once the problem is fixed.
- A check that cannot run must call `add_error()`. Unknown is not clean.

- A new AWS rule needs an entry in `src/scanners/aws_cloud/knowledge.py`, and usually one in `src/core/compliance_mapper.py`.
- Commands and settings in the documentation are tested: `tests/integration/test_docs.py`.

### Benchmarks

```bash
python -m benchmarks.accuracy             # labelled cases
python -m benchmarks.accuracy --holdout   # cases that never led to a change
python -m benchmarks.performance
```

Add a case when you change detection, and state the expected result before you run it. Do not delete a case because the scanner gets it wrong. [docs/BENCHMARKS.md](docs/BENCHMARKS.md) explains the numbers.

### Test Categories

- `tests/unit/` - Detection rules, parsers, reports and the IAM graph
- `tests/integration/` - AWS scanners with moto, and the command line

See [rules/README.md](rules/README.md) for the rule format.

---

## 🏷️ Issue Labels

| Label | Description |
|-------|-------------|
| `bug` | Something isn't working |
| `enhancement` | New feature or request |
| `documentation` | Improvements to docs |
| `good first issue` | Good for newcomers |
| `help wanted` | Extra attention needed |
| `security` | Security-related issues |

---

## 💬 Getting Help

- **GitHub Issues** - For bugs and feature requests
- **Discussions** - For questions and ideas

---

<p align="center">
  <strong>Thank you for contributing to FuFuFaFa! 🛡️</strong>
  <br>
  <sub>Together, we make cloud security accessible to everyone.</sub>
</p>
