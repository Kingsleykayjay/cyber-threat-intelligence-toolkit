# Cyber Threat Intelligence Toolkit

An educational, defensive intelligence-reporting toolkit developed for Kingsley Nwosuagwu's cybersecurity portfolio, drawing on the reporting and control-recommendation themes of his 10Alytics threat intelligence capstone.

The original coursework examined a real organization and a hypothetical threat scenario. This independent public adaptation uses **only fictional evidence**; it does not disclose the organization's identity, infrastructure, people, exposures, simulated lures or attack chains. It does not claim a real incident, actor attribution or deployed controls.

## What you can do

- Validate a synthetic indicator register for completeness and consistency.
- Summarize indicator types, confidence and verification status offline.
- Practice separating observations, hypotheses and corroborated findings.
- Map broad security risks to MITRE ATT&CK references and defensive actions.
- Use reusable intelligence brief and evidence-log templates.

## Quick start

Python 3.10+ (standard library only). No API keys, network lookups, scans or uploads are required.

```sh
python indicator_review.py examples/synthetic_indicators.csv
python -m unittest discover -s tests -v
```

The validator deliberately accepts only documentation-range IPv4 addresses and reserved .example domains. A valid row is not evidence of a malicious indicator. The summary performs no reputation checks, enrichments, correlation, attribution or detection. Never use fictional indicators as blocklists.

## Contents

| File | Purpose |
|---|---|
| [indicator_review.py](indicator_review.py) | Offline training-data validator and summary |
| [examples/synthetic_indicators.csv](examples/synthetic_indicators.csv) | Fictional indicator records |
| [docs/methodology.md](docs/methodology.md) | Intelligence lifecycle, evidence and confidence |
| [docs/defensive-mapping.md](docs/defensive-mapping.md) | Broad ATT&CK mappings and control validation |
| [docs/fictional-case-study.md](docs/fictional-case-study.md) | Worked analyst reporting example |
| [templates/intelligence-brief.md](templates/intelligence-brief.md) | Reusable brief |
| [templates/evidence-register.csv](templates/evidence-register.csv) | Evidence tracking template |
| [tests/test_indicator_review.py](tests/test_indicator_review.py) | Automated offline unit tests |

## Roadmap

- Collect feedback from SOC learners about the reporting templates.
- Expand synthetic cases and test cases.
- Document review and correction procedures for shared intelligence.

This toolkit is not a threat feed, offensive testing platform or production security control. It is independent of 10Alytics and MITRE. Only original toolkit code and documentation are distributed under the [MIT License](LICENSE); external references retain their respective rights.
