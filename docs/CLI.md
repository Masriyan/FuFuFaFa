# Command reference

`fufufafa COMMAND --help` shows every option with its default.

| Command | Purpose |
|---|---|
| `fufufafa secret scan TARGET` | Secrets in a file, directory, repository or git URL |
| `fufufafa cloud scan [PROFILE]` | Misconfigurations in an AWS account |
| `fufufafa cloud attack-paths [PROFILE]` | Chains from the internet to administrator access or data |
| `fufufafa iam analyze [PROFILE]` | Risky policies and privilege escalation paths |
| `fufufafa iac scan PATH` | Infrastructure as Code, with Checkov |
| `fufufafa container scan TARGET` | Dockerfiles, Kubernetes manifests, or an image with Trivy |
| `fufufafa rules list` | All YAML rules |
| `fufufafa rules validate [PATH]` | Check rule files |
| `fufufafa report FILE` | Convert a saved result |
| `fufufafa history` | Scans saved with `--save` |
| `fufufafa config` | Current settings, without secrets |
| `fufufafa init-db` | Create the database tables |

Global options stand before the command: `--debug`, `--version`, `--banner`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Error, crash, wrong option, or an incomplete scan |

With findings *and* an incomplete scan, the code is 1. `status` in the JSON result shows both.

## Options for every scan

| Option | Meaning |
|---|---|
| `--json` | Print the result to stdout. Messages go to stderr |
| `-o`, `--output FILE` | Write the result as JSON |
| `--report FORMATS`, `--report-dir DIR` | Write `json`, `markdown`, `html` or `sarif` files |
| `--fail-on SEVERITY` | `critical`, `high` (default), `medium`, `low`, `info` or `never` |
| `--write-baseline FILE` | Accept all current findings |
| `--baseline-days N` | New entries of `--write-baseline` expire after N days |
| `--baseline FILE` | Report only findings that are not accepted |
| `--save` | Save to the database |
| `--notify` | Send a summary to the webhook |

`secret scan` and `cloud scan` also have `--compliance`, see [COMPLIANCE.md](COMPLIANCE.md).

## Ignored secrets

`secret scan` skips lines with `fufufafa:ignore` and the files in `.fufufafaignore`. The author of the code controls both, so they are not used for git URLs. The result lists under `limitations` how much was hidden.

| Option | Meaning |
|---|---|
| `--no-ignores` | Report everything. For code of somebody else in a local directory |
| `--ignores` | Use them for a git URL too |

## Baselines

```bash
fufufafa cloud scan --write-baseline baseline.json --baseline-days 90
fufufafa cloud scan --baseline baseline.json
```

An entry can be edited by hand:

```json
"4f1c0a...": {"count": 1, "rule_id": "S3-NO-LOGGING", "first_seen": "2026-12-18",
              "expires": "2027-03-18", "reason": "Accepted by the platform team"}
```

- Accepted findings stay in the JSON result under `suppressed`.
- An expired entry is reported again with the status `exception_expired`.
- Writing the baseline again keeps `first_seen` and `reason`.
- A replaced secret is reported, even if it looks the same when it is masked.
- A baseline of one AWS account is refused for another one.
- An entry counts as fixed, and is removed by `--write-baseline`, only if the scan was complete and covered at least the same services, regions, checks, exclusions and ignore settings. The target itself is not compared: use one file for each target.
- One file can hold several kinds of scan.
- Baselines of version 0.3.0 still work. They lack the last protections until they are written again.

## Examples

```bash
fufufafa secret scan ./vendor-code --no-ignores
fufufafa secret scan . --no-history --exclude "docs/*"
fufufafa cloud scan my-profile --regions eu-west-1 --services s3,ec2 --json
fufufafa iam analyze --validate --graph iam.mmd
fufufafa cloud attack-paths --validate --graph paths.mmd --report html
fufufafa iac scan ./terraform --checkov-config ./trusted-checkov.yaml
```
