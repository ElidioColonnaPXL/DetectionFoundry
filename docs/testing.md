# Testing

Every implementation is tested against positive events (must fire) and negative events (must not).

| Format | How | Runs in |
| --- | --- | --- |
| Sigma | Converted with the pySigma SQLite backend and run against the test events in an in-memory SQLite database (case-insensitive columns, regex support). Correlation rules are supported. | `pytest`, CI |
| SPL / KQL / Lucene | Generated from the tested Sigma rule; `convert --check` fails if a committed query is stale. Hand-written queries are reviewed, not executed. | CI |
| YARA | Compiled with YARA-X. Fixtures are built at test time: the listed strings inside a minimal PE header, or a plain file. No malware is stored. | `pytest`, CI |
| Wazuh | Rules replayed through `wazuh-logtest` in the official `wazuh/wazuh-manager` container, with the full built-in ruleset loaded. | `foundry wazuh-test`, CI (Docker) |
| Metadata | Schema, ATT&CK IDs, README sections, ID ranges, tag consistency. | `foundry validate`, CI |
| Intel | Gap report and MISP export on fixture feeds, fully offline. | `pytest`, CI |

## Why Wazuh tests use shim rules

`wazuh-logtest` cannot decode a Windows event the way the agent's eventchannel reader does, so a
Sysmon event pasted into logtest never reaches the built-in Windows rules. The harness installs
`foundry/wazuh/test_shims.xml` into the test container only (as
`ruleset/rules/0596-detectionfoundry-test-shims.xml`). The shims match the same JSON structure
and put the event in the same groups (`sysmon_event1`, `sysmon_event_10`,
`authentication_success`...), so our rules and the built-in rules compete exactly as on a real
manager. The shims are never part of the deployable bundle.

## Running locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
make test            # validate + convert --check + coverage --check + pytest
make wazuh-test      # needs Docker, about a minute
```

The first run downloads the ATT&CK STIX bundle into `.cache/`. Offline, point
`FOUNDRY_ATTACK_STIX` at a saved copy of `enterprise-attack.json`.

## Test data honesty

`detection.yml` `test_data` says where the events came from: `synthetic` (written from the
advisory or article), `lab` (captured in a lab) or `public-dataset` (e.g. EVTX-ATTACK-SAMPLES,
OTRF Security Datasets). Upgrading synthetic tests to lab captures is the best next step for any
detection, and a good thing to mention in interviews.
