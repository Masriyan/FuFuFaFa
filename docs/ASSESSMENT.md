# Engineering assessment of 0.3.0

Written on 2026-12-18, before any source file was changed. Every entry marked **confirmed** was reproduced by running the code. The column *Test* names the regression test. These tests were run against the code of 0.3.0 as well, where they fail.

The assessment itself is unchanged. Section "Found during the work" was added later.

Method: all of `src/`, the tests, the rules, the packaging, the Docker files and the CI workflow were read. Suspected defects were then executed against stubs, moto, real Checkov 3.4.15, real Trivy 0.77.0 and a Podman build of the Dockerfile.

State at the start: 572 tests passed on Python 3.10, 3.12, 3.14 and 3.15; black, isort, flake8 and mypy were clean; coverage was 89 %; `pip-audit` found no known vulnerability (without the extra `iac`, see A36). The defects below existed although all of that was green.

## P0: critical

| ID | Where | Defect and impact | Reproduction | Fix | Test |
|---|---|---|---|---|---|
| A1 | `iac/scanner.py` `_run_checkov` | **Confirmed.** Checkov reads `.checkov.yaml` from the scanned directory. `external-checks-dir` in it runs Python code from the scanned repository, and `skip-check` hides findings. Scanning an untrusted repository is remote code execution. | Put a `.checkov.yaml` with `external-checks-dir` next to a `.tf` file, then `iac scan` | Keep the target's configuration from being read: `--directory=PATH` and an empty working directory. Say so in the result | `test_iac_container.py::TestCheckovIsolation` |

## P1: high

| ID | Where | Defect and impact | Reproduction | Fix | Test |
|---|---|---|---|---|---|
| A2 | `utils/git_helper.py` `_clone` | **Confirmed.** `FUFUFAFA_GIT_TOKEN` is sent to whatever host is in the URL. It is also visible in the process list and is written to the clone's `.git/config`. | `secret scan https://other.host/r.git` with a token set | Bind the token to one host; pass it through a credential helper in the environment | `TestGitToken` |
| A3 | `secrets/scanner.py` `_merge` | **Confirmed.** Two different keys with the same prefix on the same line have the same fingerprint, so a rotated key hides the old one in the history. A leaked key is not reported. | Commit key 1, replace it with key 2: one finding | Compare by a keyed hash that never leaves the process | `test_replaced_key_is_still_found_in_history` |
| A4 | `core/baseline.py` | **Confirmed.** For the same reason, a new key on the line of an accepted key is accepted too. | Baseline key 1, replace it: zero findings | Store a 12-bit check value next to the fingerprint | `test_baseline_does_not_accept_a_replaced_key` |
| A5 | `aws_cloud/scanner.py` `_check_function` | **Confirmed.** When KMS refuses to decrypt Lambda variables, AWS returns `Environment.Error`. The function was shown as clean. | Stub with `Environment: {Error: ...}`: `completed`, no error | Record an error | `test_lambda_variables_that_cannot_be_read` |
| A6 | `aws_cloud/scanner.py` `_check_cloudtrail` | **Confirmed.** A trail that records no management events satisfies CIS 3.1. False PASS. | Event selector with `IncludeManagementEvents: false` | Read the event selectors | `test_cloudtrail_without_management_events` |
| A7 | `core/compliance_mapper.py` `assess` | **Confirmed.** PASS is given when only one region was scanned, and when the account has no such resource. An `iam analyze` result passes eight CIS controls that it never checked. | `cloud scan --regions us-east-1`; `assess()` on an IAM result | NOT_ASSESSED, NOT_APPLICABLE and ERROR | `TestCompliance` |
| A8 | `core/baseline.py` | **Confirmed.** Findings without an ARN have the same fingerprint in every account, so a baseline of one account hides findings of another. | Baseline GuardDuty in account 1, apply to account 2 | Store the account in the baseline and refuse another | `test_baseline_of_another_account` |
| A9 | `iam_analyzer/graph.py` | **Confirmed, missed paths.** `iam:AddUserToGroup`, `iam:PutRolePolicy` or `iam:AttachRolePolicy` on a role that can be assumed, `lambda:UpdateFunctionCode`, `ssm:SendCommand` and `iam:SetDefaultPolicyVersion` are listed as dangerous but give no path. Policies with `${aws:username}` never match. | `iam:AddUserToGroup` on an administrator group: no path | Add the edges; resolve policy variables | `TestEscalationMethods` |
| A10 | `iam_analyzer/graph.py` | **Confirmed, false paths.** A trust policy Deny is ignored. `iam:PassedToService` is ignored, so a role that may only go to EC2 is shown as a Lambda path. A conditional Deny, the usual "deny without MFA", leaves the path critical. A permissions boundary does not limit what "administrator" means. | See the probes in the tests | Three-valued condition evaluation; evaluate trust Deny and boundaries | `TestConditions`, `TestBoundary` |
| A11 | `iam_analyzer/graph.py` | **Confirmed.** ARNs are built with the partition `aws`. In GovCloud and China, trust in the account root never matches and paths disappear without a message. | The same account with `arn:aws-us-gov:` | Take the partition from the principals | `test_other_partitions` |
| A12 | `iam_analyzer/analyzer.py` `_check_trust` | **Confirmed.** `NotPrincipal` with Allow, and GitHub OIDC subjects such as `repo:*/*:*`, `repo:my*` or a negated operator, trust everybody but are not reported. | Trust policies in the tests | Check the owner part of the subject and the operator | `TestTrust` |

## P2: medium

| ID | Where | Defect and impact | Fix | Test |
|---|---|---|---|---|
| A13 | `aws_cloud/scanner.py` `_check_kms`, `_check_cloudtrail` | **Confirmed.** One key with a restrictive policy stops the check of all other keys in the region. Reported as partial, but findings are lost. | Isolate each resource | `test_one_denied_key_does_not_hide_the_others` |
| A14 | `container/scanner.py` `_scan_directory` | **Confirmed.** Unreadable directories are skipped without an error. | `onerror` handler | `test_unreadable_directory_is_not_clean` |
| A15 | `container/scanner.py` `_check_manifest` | **Confirmed.** One malformed manifest (`volumes: 5`) aborts the whole scan. | Isolate each file | `test_malformed_manifest_does_not_stop_the_scan` |
| A16 | `container/scanner.py` `_scan_image` | **Confirmed.** An image in which Trivy recognises nothing (`hello-world`) is "No issues found". End-of-life systems, for which no new advisories exist, are not mentioned. `.trivyignore` and `trivy.yaml` in the working directory hide findings. | Error, finding, empty working directory, schema check | `TestImage` |
| A17 | `main.py` `ErrorHandlingGroup` | **Confirmed.** An unexpected exception exits with code 1, which means "findings". | Exit code 2 | `test_crash_is_not_reported_as_findings` |
| A18 | `secrets/scanner.py` `_scan` | **Confirmed.** A subdirectory of a repository is scanned without history and without a message, even with `--history`. | Error when history was requested, and a field in the result | `test_history_of_a_subdirectory` |
| A19 | `secrets/scanner.py` | **Confirmed.** UTF-16 without a byte order mark counts as binary. `.vscode` and `.idea` are skipped, although settings with tokens are committed there. Excluded files are not counted. | Detect UTF-16; scan both folders; count | `test_encodings`, `test_excluded_files_are_counted` |
| A20 | `aws_cloud/scanner.py` `_report_open_rule` | **Confirmed.** Protocols without ports (ESP) are reported as open SSH, RDP and databases. UDP 22 is reported as SSH. | Use ports only for TCP and UDP | `test_security_groups` |
| A21 | `aws_cloud/scanner.py` `_check_bucket_access` | **Confirmed by reading.** If the account setting cannot be read, the bucket is reported as unprotected with full confidence. Any Deny with `aws:SecureTransport` counts, even for one action. | Lower confidence; require all principals, actions and objects | `test_s3_tls_policy`, `test_s3_unknown_account_setting` |
| A22 | `utils/aws_boto_helper.py` | **Confirmed by reading.** Credentials of an assumed role are not refreshed, so a scan longer than one hour fails. There is no way to set an external ID, although the scanner itself recommends one. | Refreshable credentials; `FUFUFAFA_AWS_EXTERNAL_ID` | `test_assumed_role_is_refreshed` |
| A23 | `config/settings.py` | **Confirmed by reading.** `.env` of the current directory can set `FUFUFAFA_IAC_CUSTOM_RULES_PATH`, which runs Python code. The CI recipe in the README runs inside the scanned repository. | Accept that setting from the real environment only; `FUFUFAFA_ENV_FILE` | `test_env_file_cannot_run_code` |
| A24 | `scanners/base.py`, reports | Missing: category, region, account, references, evidence. Confidence is not shown in reports. No expiry for accepted findings, no first seen or last seen. Exact duplicates are possible. | Extend the schema, all additive | `test_base_scanner.py`, `TestBaseline` |
| A25 | `iam_analyzer/graph.py` `_edges_from` | **Measured.** Quadratic: 200, 400 and 800 identities take 0.30, 1.14 and 4.82 s. | Skip identities that cannot perform an action at all | `benchmarks/performance.py` |
| A26 | CI, Docker | No dependency audit, SBOM or image build in CI. Two builds on the same day gave Checkov 3.4.15 and 3.2.459. | CI jobs; a minimum Checkov version | CI |

## P3: low

| ID | Where | Defect |
|---|---|---|
| A27 | `iam_analyzer/analyzer.py` | A group that is missing in the answer is skipped without an error |
| A28 | `config/settings.py` | Default database password in the source |
| A29 | `reports/generator.py` | Two reports in the same second overwrite each other |
| A30 | `aws_cloud/scanner.py` | `0.0.0.0/1` plus `128.0.0.0/1` is the whole internet but is not reported |
| A31 | `aws_cloud/scanner.py` | Errors do not say in which region a check failed, nor whether access was denied or the call was throttled |

## Found during the work

| ID | Where | Defect | Found by | Test |
|---|---|---|---|---|
| A32 | `utils/git_helper.py` | On a desktop, the clone of a private repository without a token opened a password dialog (`SSH_ASKPASS`) and waited forever | A test that hung | `test_git_gets_it_for_the_right_host` |
| A33 | `secrets/entropy.py` | `sha256=HASH` lines, as in the `RECORD` file of every Python package, were reported as secrets: 9,441 of 9,838 findings in a real folder. Public SSH keys too | Scan of real packages | `test_hashes_and_public_keys_are_no_secrets` |
| A34 | `secrets/patterns.py` | Passwords in JDBC URLs, PHP constants, XML settings and `curl -u` were missed | Benchmark | `test_passwords_in_other_formats` |
| A35 | `container/scanner.py` | `bash <(curl ...)` and `sh -c "$(curl ...)"` were missed | Benchmark | `test_bad_line` |
| A36 | Dependency of the extra `iac` | **Open.** Checkov 3.4.15 requires `asteval==1.0.6`. Two advisories, one of them a complete sandbox escape (GHSA-9w56-46f6-3qhx, fixed in 1.0.9). Checkov evaluates expressions of the scanned files with it, so untrusted Terraform may run code. Not reproduced. Also affected: `orjson` 3.13.0 and `ecdsa` 0.19.2, both without a fixed version. The first audit missed this, because Checkov was not installed in that environment | Audit of the image | `test_command`: no credentials in the environment of Checkov |

## Found by the review after the work

An independent review of the finished code found these. The tests fail on the code before the correction.

| ID | Where | Defect | Test |
|---|---|---|---|
| A37 | `utils/git_helper.py` | **Security.** `core.fsmonitor` in the `.git/config` of the scanned directory ran a program. The remote of a partial clone did too | `test_configuration_runs_no_program`, `test_missing_objects_are_not_fetched` |
| A38 | `iam_analyzer/analyzer.py` | Trust in `*` was critical although a `Deny` limited it to the organization | `test_who_is_really_everyone` |
| A39 | `iam_analyzer/analyzer.py` | Any condition, even `aws:SecureTransport`, hid a cross-account trust | `test_condition_must_limit_the_foreign_account` |
| A40 | `secrets/scanner.py` | The scanned repository could hide its secrets without notice | `test_git_url_cannot_hide_findings`, `test_target_cannot_hide_findings_in_silence` |
| A41 | `secrets/detector.py` | **Security.** Other passwords on the line of a finding were written to the results | `test_rest_of_the_line_is_not_shown` |
| A42 | `attack_path/scanner.py` | S3 Block Public Access and public ACLs were ignored | `test_public_access_block_wins_over_policy_and_acl`, `test_public_acl` |
| A43 | `attack_path/model.py` | A short conditional path hid a longer certain one, which lowered the severity | `test_conditional_shortcut_does_not_hide_a_certain_chain` |
| A44 | `aws_cloud/scanner.py` | Function URLs limited to an organization were public | `test_public_function_url` |
| A45 | `attack_path, secrets/detector.py` | Quadratic time: 78 s for 1,000 roles and 500 buckets, 24 s for a line of 1 MB | `test_large_account_is_fast`, `test_time_grows_with_the_size_only` |
| A46 | `core/baseline.py` | A smaller scan reported the rest as fixed and dropped its entries | `test_smaller_scan_fixes_nothing`, `test_hidden_findings_are_not_fixed` |
| A47 | `aws_cloud/scanner.py` | Wrong S3 ARNs in GovCloud and China, so a correct TLS policy was not recognised | `test_s3_in_other_partitions` |
| A48 | `aws_cloud/scanner.py` | Networks in prefix lists were ignored | `test_security_group_with_a_prefix_list` |
| A49 | `iam_analyzer/analyzer.py` | Throttled service control policies were no error | `test_throttled_service_control_policies_are_an_error` |
| A50 | `aws_cloud/scanner.py` | An ignore comment in a Lambda variable hid its secret | `test_lambda_variables_cannot_hide_themselves` |
| A51 | `iam_analyzer/analyzer.py` | Look-alike hosts counted as the GitHub OIDC provider | `test_github_provider_is_compared_as_a_host` |
| A52 | `database/session.py` | Account, region, impact and evidence were not saved | `test_save_and_history` |
| A53 | `pyproject.toml` | Typer 0.12 to 0.15 was allowed, but does not work with a current Click | Lowest versions installed by hand |
| A54 | `iam_analyzer/analyzer.py` | In GovCloud and China, policies owned by AWS counted as policies that a user can change: false escalation paths | `test_policies_of_aws_cannot_be_changed` |

Open: a file name with a line break is cut off in findings from the git history (GitPython). The secret itself is found.

## Not defects

Checked and left alone: escaping in all report formats, file modes, masking in logs, retry configuration (adaptive, eight attempts), pagination, the rule loader, webhook signatures, the Docker user, and the separation of scanners from the CLI. The result dictionary as the only contract between scanners and consumers works well, so no new architecture layers are needed.

## Testing gaps

- No test ran real Checkov or Trivy, so A1 and A16 stayed hidden behind stubs.
- Assume-role and client creation were not tested (69 % coverage).
- There was no labelled data set, so accuracy could not be stated.

## Roadmap

1. A1 to A12 with regression tests.
2. A13 to A25; finding schema; baseline version 2.
3. Attack paths across services, built on the corrected IAM graph.
4. Benchmarks, CI, documentation.
