# Adding a detection

```bash
python -m foundry new windows rundll32-from-user-dirs   # or linux | web | file
```

This creates `detections/windows/rundll32-from-user-dirs/` with the next DF ID, a fresh Sigma
UUID and its Wazuh ID range filled in. Then:

1. **detection.yml**: title, description, ATT&CK IDs, CVEs, data sources, false positives.
2. **sigma.yml**: write the logic. Use the field names of the Sigma taxonomy (`Image`,
   `CommandLine`, `c-uri`...), not SIEM fields: pipelines translate them.
3. **tests/sigma_positive.json / sigma_negative.json**: a JSON list of events with Sigma field names.
   Every positive event must fire on its own; no negative may fire. Put the lookalikes that
   matter in the negatives (the admin tool, the scanner, the legitimate updater).
4. **wazuh.xml + tests/wazuh.yml**: see [wazuh.md](wazuh.md).
5. **README.md**: fill in all sections, the triage playbook especially.
6. Run the checks:

```bash
python -m foundry validate
python -m foundry convert          # writes queries/*.spl|kql|lucene
python -m pytest                   # Sigma and YARA behaviour tests
python -m foundry wazuh-test --only DF-0015   # needs Docker
python -m foundry coverage         # ATT&CK map and README catalog
```

Commit everything, including the generated queries and coverage files. CI fails if they are stale.

## From a CVE gap issue

The weekly intel job opens issues labelled `cve-gap` for recently exploited CVEs in products you
watch that nothing in the library would see. For each one:

1. Read the advisory. Does exploitation leave a trace in logs you collect (web access/error logs,
   auth logs, process creation, network)? If not, close the issue with the reason.
2. If yes, scaffold a detection, put the CVE in `cves` and the Sigma tag `cve.YYYY-NNNNN`, set
   `intel.kev: true`, and write the rule against the exploit's observable behaviour, not a
   version banner.
3. After merge, the next gap report lists the CVE as covered.

## YARA rules

`python -m foundry new file <slug>` gives `yara.yar` and `tests/yara.yml`. Tests build synthetic
fixtures at test time (strings inside a minimal PE or a plain file). Never commit real samples;
record the sample's SHA-256 in `meta.sample_sha256` instead.
