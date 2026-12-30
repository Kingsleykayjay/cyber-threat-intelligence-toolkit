# Defensive mapping and control review

These are generic hypotheses, not findings about a real organization or confirmed attack attribution. Mappings reference MITRE ATT&CK Enterprise documentation checked December 30, 2026.

| Broad risk | ATT&CK technique reference | Defensive recommendation | Evidence to review |
|---|---|---|---|
| Suspicious message reports | [T1566 Phishing](https://attack.mitre.org/techniques/T1566/) | [M1017 User Training](https://attack.mitre.org/mitigations/M1017/); review email filtering and reporting processes | Training participation, reporting workflow, mail-control review |
| Possible account misuse | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | [M1032 Multi-factor Authentication](https://attack.mitre.org/mitigations/M1032/); enforce appropriate access policy | MFA coverage, access exceptions, account review |
| Unexplained authentication activity | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Review authentication logs and [M1047 Audit](https://attack.mitre.org/mitigations/M1047/); assess anomaly detection using [DET0560](https://attack.mitre.org/detectionstrategies/DET0560/) as a reference | Log completeness, review records and analyst disposition |

Additional cross-cutting recommendations: audit unnecessary public information exposure, apply least privilege and periodically review security-control effectiveness. These are proposed actions, not verified deployments. MFA reduces risk but does not establish that an account is protected against every threat. Assess all controls with appropriate owners and authorized tests.
