# Compliance

```bash
fufufafa cloud scan --compliance cis-aws,iso-27001 --report html
```

This maps findings to controls. It is **not a certification and not an audit**. Only controls that FuFuFaFa can check are listed.

| Name | Framework | Controls | Can pass |
|---|---|---:|---:|
| `cis-aws` | CIS AWS Foundations Benchmark v5.0.0 | 23 | 23 |
| `pci-dss` | PCI DSS v4.0.1 | 4 | 1 |
| `nist-800-53` | NIST SP 800-53 Rev. 5 | 12 | 0 |
| `nist-csf` | NIST Cybersecurity Framework 2.0 | 9 | 0 |
| `iso-27001` | ISO/IEC 27001:2022 Annex A | 10 | 0 |
| `soc2` | SOC 2 Trust Services Criteria | 5 | 0 |
| `aws-waf-security` | AWS Well-Architected, Security Pillar | 8 | 0 |

Why so many can never pass: requirements such as "least privilege" also ask for processes and reviews. A finding shows that the requirement is not met. No finding does not show the opposite. The mappings of the last five frameworks are our own reading of the requirements and were not reviewed by an auditor.

## Status

| Status | Meaning |
|---|---|
| `PASS` | All checks ran without errors, in all regions, on at least one resource, and found nothing |
| `FAIL` | At least one finding. Findings in a baseline count too |
| `NOT_APPLICABLE` | The account has no resource of this kind |
| `NOT_ASSESSED` | A service or region was not scanned, or the rules cover only a part of the requirement |
| `ERROR` | A check could not run |

Each control in the JSON result has `reason`, `coverage` (`full` or `partial`), `rules`, `evidence` (finding IDs, at most 50) and `remediation`.
