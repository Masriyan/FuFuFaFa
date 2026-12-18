# Troubleshooting

Start with the [common errors](../HOW_TO_USE.md#common-errors-and-how-to-solve-them). This list has more special cases.

| Message or symptom | Cause and solution |
|---|---|
| Exit code 2, "The scan is incomplete" | At least one check could not run. The list below the message says which, and the JSON result says why (`kind`) and where (`regions`) |
| `AccessDenied` | The identity lacks a permission. Use `SecurityAudit`, see [CONFIGURATION.md](CONFIGURATION.md) |
| `OptInRequired`, `InvalidClientTokenId` in one region | The region is not enabled, or a policy forbids it. Choose regions with `--regions` |
| "Service control policies could not be read" | Normal in a member account. Paths may be reported that the organization forbids |
| A compliance control is `NOT_ASSESSED` after a scan without findings | `--regions` or `--services` was used, or the control is only partly covered. The reason is in the report |
| "Only a part of the history" or "newest N commits" | Raise `--max-commits`. In CI, check out the whole history (`fetch-depth: 0`) |
| "The git history was not scanned" | The target is a subdirectory. Scan the root of the repository |
| "The git token is for github.com and was not sent" | Set `FUFUFAFA_GIT_TOKEN_HOST` |
| "Checkov is not installed" | `pip install ".[iac]"` in the FuFuFaFa folder |
| Settings in `.checkov.yaml` have no effect | On purpose: the file can run code. Pass a file you trust with `--checkov-config` |
| `FUFUFAFA_IAC_CUSTOM_RULES_PATH runs code` | Move the setting from `.env` to the real environment |
| "Trivy found no packages" | The image has no package list, such as images built from `scratch`. Nothing was checked |
| `.trivyignore` has no effect | On purpose: it would hide findings without a trace. Use a baseline |
| "Baseline belongs to AWS account" | Use one baseline for each account |
| "Unexpected ...Error" | A bug. Run `fufufafa --debug` with the same command, and report it without credentials |
