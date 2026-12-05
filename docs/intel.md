# Threat intelligence pipeline

The library tracks vulnerabilities and threats with free, public sources, and is ready for a MISP
instance later.

```
CISA KEV ─┐
FIRST EPSS├─> python -m intel.gap_report ─> coverage/CVE_COVERAGE.md, coverage/cve-coverage.json
MISP feed ┘                              └> GitHub issues (label cve-gap) for new, high-priority gaps

detections/ ─> python -m intel.misp_export ─> build/misp/ (MISP feed: manifest.json + events)
                                           └> --push to a MISP instance (PyMISP)
```

## Sources

| Source | What it adds | Access |
| --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploited in the wild, ransomware use, date added | JSON from the `cisagov/kev-data` GitHub repo |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days | `api.first.org` |
| [CIRCL OSINT feed](https://www.circl.lu/doc/misp/feed-osint/) | MISP events naming the CVE, with threat actor, malware and ATT&CK galaxy tags | MISP feed format, no instance needed |
| Your MISP instance | Same, from your own sharing groups | `MISP_URL` + `MISP_KEY` (optional) |

## What counts as relevant

`intel/watchlist.yml` lists the product classes this library has telemetry for, as regexes on the
KEV vendor/product. Each watch area can name generic detections that catch common
post-exploitation for that class (a web shell spawning a shell, LSASS access...). A KEV CVE in a
watched product is then:

- **covered**: a detection lists it in `cves`
- **generic**: no specific rule, a generic detection applies
- **gap**: nothing in the library would see it

Extend the watchlist when you start collecting a new log source; that is what keeps the report
honest.

## Priority

`40` for being in KEV, `+15` known ransomware use, `+25 x EPSS percentile`, `+10` if added in the
last 30 days (`+5` within 90), `+5` if a MISP event mentions it, `+5` more if MISP names an actor
or malware. Issues open only for gaps added within `report.recent_days` with priority at or above
`issue_min_priority`, at most `max_issues_per_run` per run, and never twice for the same CVE.

## Running it

```bash
python -m intel.gap_report                                  # live feeds
python -m intel.gap_report --misp-feed https://www.circl.lu/doc/misp/feed-osint
python -m intel.gap_report --kev-file kev.json --epss-file epss.json --misp-dir saved-feed/
python -m intel.gap_report --open-issues --dry-run          # show which issues it would open
python -m intel.misp_export                                 # build/misp/
```

The `intel-sync` workflow runs the report every Monday, commits the refreshed report and opens
issues. Run it by hand from the Actions tab at any time.

## When the MISP instance exists

1. Install PyMISP: `pip install pymisp`.
2. Set `MISP_URL`, `MISP_KEY` (and `MISP_VERIFY_TLS=false` for a self-signed lab certificate) as
   environment variables, or as repository secrets for the workflow.
3. `gap_report` then also reads vulnerability events from your instance.
4. `misp_export --push` publishes every detection as an event with its Sigma/YARA rules as
   attributes and ATT&CK galaxy tags. Event UUIDs derive from the DF ID, so re-pushing updates.
5. Alternatively, subscribe the instance to `build/misp/` as a MISP feed.
