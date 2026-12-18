# Architecture

```mermaid
graph LR
    CLI[CLI] --> S
    W[Celery worker] --> S
    subgraph S[Scanners]
        S1[secrets]
        S2[aws_cloud]
        S3[iam_analyzer]
        S6[attack_path]
        S4[iac]
        S5[container]
    end
    S3 --> S6
    S --> R[Result: findings and errors]
    R --> C[Compliance] --> B[Baseline] --> O[Terminal, reports, database, webhook]
```

Every scanner returns the same result dictionary (`src/scanners/base.py`). Nothing else connects scanners with reports, compliance, baselines, the database and notifications.

## Result

| Field | Meaning |
|---|---|
| `status` | `completed`, or `partial` when a check could not run |
| `errors` | `component`, `message`, `count`, `kind` (`access_denied`, `throttled`, `unavailable` or `error`) and `regions` |
| `findings` | See below |
| `suppressed` | Findings accepted in a baseline. Only with `--baseline` |
| `compliance` | Only with `--compliance` |
| `metadata` | What was scanned, and `limitations`: what the scan cannot know |

## Finding

| Field | Meaning |
|---|---|
| `rule_id`, `title`, `description`, `suggestion`, `references` | The rule and how to fix the problem |
| `fingerprint` | The same problem has the same value in every scan. Baselines use it |
| `finding_id` | One occurrence: also covers the account and the place |
| `severity` | How bad it is if it is true: `critical` to `info` |
| `confidence` | How sure the scanner is that it is true, 0 to 1. Independent of the severity |
| `category` | `secret`, `misconfiguration`, `vulnerability` or `attack_path` |
| `resource_id`, `resource_type`, `resource_arn`, `account_id`, `region`, `file_path`, `line_number`, `commit_hash` | Where it is |
| `impact`, `evidence` | What can happen, and the API call or tool that showed it |
| `status` | `open`, `accepted` (in a baseline) or `exception_expired` |
| `first_seen`, `last_seen` | `first_seen` is known only with a baseline |

## IAM model

`iam analyze` reads the account once (`iam:GetAccountAuthorizationDetails`) and calculates which identity can become which other one.

| Evaluated | Not evaluated |
|---|---|
| Identity policies, groups, explicit deny | Session policies: they exist only during a session |
| Permissions boundaries | Resource policies other than role trust policies |
| Service control policies, if they can be read | Resource control policies |
| Trust policies with `Deny` and `NotPrincipal` | VPC endpoint policies |
| Policy variables and conditions on the identity, the account and `iam:PassedToService` | Conditions on the request: source address, MFA, tags. The path is then *conditional* |

A condition has three answers: met, not met, unknown. Unknown never hides a path, and never makes it certain:

| State | Severity | Confidence |
|---|---|---|
| Confirmed by the IAM policy simulator (`--validate`) | critical | 0.95 |
| Follows from the policies | critical | 0.8 |
| Depends on something unknown | high | 0.5 |

With `--validate`, a step that the simulator denies is dropped and another path is searched. The simulator does not read trust policies.

## Attack paths

`cloud attack-paths` adds exposure, compute and data to the IAM graph, and searches for paths from the internet to administrator access or to data.

| Relation | Evidence | Validation |
|---|---|---|
| Internet reaches an instance | Public address, security group, route to an internet gateway | inferred |
| Internet reaches a database | `PubliclyAccessible` and an open port | inferred |
| Internet invokes a function | Function policy or public function URL | observed |
| Internet reads a bucket | `s3:GetBucketPolicyStatus` | observed |
| Internet assumes a role | Trust policy for everybody, without a condition | observed |
| Instance or function has a role | Instance profile, function configuration | observed |
| Identity reads a bucket, runs commands (`ssm:SendCommand`), replaces code (`lambda:UpdateFunctionCode`) | IAM policies | inferred, or validated with `--validate` |
| Identity becomes another identity | IAM model above | inferred |

Each relation in `evidence` has its source, time, confidence and validation state. `missing_evidence` names what was not read. The risk score starts with the value of the target and is reduced for every doubt; `risk_factors` lists each step of the calculation. Data counts as sensitive when the bucket or database has a tag such as `DataClassification=confidential`.

Not covered: load balancers, API Gateway, CloudFront, containers, VPC peering, network ACLs, KMS key policies, object ACLs, and access that a bucket policy gives to single identities.
