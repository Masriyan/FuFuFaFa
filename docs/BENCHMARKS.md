# Benchmarks

Measured on 2026-12-18 with Python 3.15.3, Checkov 3.4.15 and moto, on one Linux computer.

```bash
python -m benchmarks.accuracy             # needs Checkov for the area "iac"
python -m benchmarks.accuracy --holdout
python -m benchmarks.performance
```

## How to read the accuracy numbers

The cases are small, synthetic and written by the maintainers. They show whether a change makes detection better or worse. **They do not predict the accuracy on your code or account.**

- *Precision*: how many of the reported findings are right. *Recall*: how many of the expected ones are reported.
- *FPR*: share of the clean cases with any finding. *FNR*: 1 - recall.
- AWS cases run against moto, not against AWS.
- `iam`, `s3`, `ec2` and `iac` count only the rules that a case is about (`*_LABELLED` in the code). `IAM-ESCALATION-RISK` is not measured.

## Held-out cases

Written after the scanners were finished, and run once. Nothing was changed because of them, so this is the more honest result.

| Area | Cases | Precision | Recall | FPR | Target (95 % / 90 %) |
|---|---:|---:|---:|---:|---|
| secrets | 30 | 100 % | 66.7 % | 0 % | **recall missed** |
| iam | 16 | 100 % | 91.7 % | 0 % | reached |
| container | 8 | 100 % | 60.0 % | 0 % | **recall missed** |

Version 0.3.0 has the same numbers here: the new version is not better at unknown formats. Known misses:

- Secrets: `mysqldump -pSECRET`, `sshpass -p`, `const dbPassword = "..."` in Go, `Environment="X=..."` in systemd units, `password=...` in the middle of a log line
- IAM: pass-role through Step Functions and App Runner
- Containers: a script that is downloaded and run in two steps, and a pipe into `python3`

## Development cases

These cases were used to find and fix weaknesses. The result after that is 100 % by construction, and says only that nothing has become worse since.

| Area | Cases | 0.3.0 precision / recall | First run | Now |
|---|---:|---|---|---|
| secrets | 52 | 95.2 % / 83.3 % | 95.2 % / 83.3 % | 100 % / 100 % |
| iam | 32 | 97.1 % / 94.3 % | (1) | 100 % / 100 % |
| container | 21 | 100 % / 90.9 % | 100 % / 90.9 % | 100 % / 100 % |
| iac | 9 | 100 % / 100 % | 100 % / 100 % | 100 % / 100 % |
| s3 | 8 | 100 % / 71.4 % | 100 % / 100 % | 100 % / 100 % |
| ec2 | 16 | 90.0 % / 75.0 % | 100 % / 91.7 % | 100 % / 100 % |
| compliance | 7 | 66.7 % / 100 % | 100 % / 100 % | 100 % / 100 % |

"First run" is the new version before the benchmark led to any change.

(1) The first run gave 39.5 % / 85.0 %, mainly because labels were wrong: the cases did not expect `IAM-ADMIN-POLICY` for a role that has full access, and two rules had no labels. The labels were corrected. Two real misses (pass-role through Data Pipeline and Bedrock AgentCore) were fixed.

The service control policy of one IAM case was not passed to 0.3.0, which cannot evaluate it.

## Findings in real code

Secret scan of the 8,560 files (70 MB) in the `site-packages` folder of a Checkov installation:

| | 0.3.0 | Now |
|---|---:|---:|
| All findings | 9,838 | 402 |
| High and critical | 8 | 8 |

9,441 of them were hashes in `RECORD` files. The 8 high and critical findings are test keys and example passwords in the packages: they have the form of a secret, but protect nothing.

## Performance

Best of three rounds.

| | 0.3.0 | Now |
|---|---:|---:|
| IAM, 200 identities | 0.252 s | 0.022 s |
| IAM, 400 identities | 1.009 s | 0.060 s |
| IAM, 800 identities | 4.064 s | 0.194 s |
| Secrets, 40 files | 0.090 s | 0.093 s |
| Secrets, 40 files and 300 commits | 1.289 s | 1.245 s |
| Peak memory | 70 MB | 71 MB |
