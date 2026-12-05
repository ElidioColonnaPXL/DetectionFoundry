# DF-XXXX: Short title

| | |
| --- | --- |
| ATT&CK | [T0000 Technique name](https://attack.mitre.org/techniques/T0000/) |
| Data source | Log source and event IDs |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | Where this came from (article, CVE from the intel pipeline, lab finding) |

## Why this detection exists

The threat, who uses it, and why defenders should care. Link the article or advisory.

## Detection logic

What the rule matches, in plain words, and why those conditions were chosen.

## Triage playbook

1. First thing an analyst checks, and what answer escalates.
2. Related activity to pivot to (parent process, network, other detections in this library).
3. Containment and remediation steps.

## False positives and tuning

Known benign triggers and how to exclude them without blinding the rule.

## Blind spots and evasion

What an attacker can change to avoid this rule, and what other detection would still catch it.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | describe the events in tests/sigma_positive.json | all fire |
| Sigma negative | describe the events in tests/sigma_negative.json | no alert |
| Wazuh | tests/wazuh.yml | rule WAZUH_ID fires only on the malicious case |

## References

- Source, [title](https://example.org)
