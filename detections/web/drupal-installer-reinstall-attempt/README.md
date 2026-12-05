# DF-0014: Drupal installer used on an installed site

| | |
| --- | --- |
| ATT&CK | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| CVE | [CVE-2026-132165](https://www.drupal.org/sa-core-2026-017) (Drupal core, highly critical), in the CISA KEV catalog |
| Data source | Access logs in front of Drupal (Apache, Nginx, reverse proxy, WAF) |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | Picked by the [intel pipeline](../../../intel/) from the CISA KEV catalog |

## Why this detection exists

SA-CORE-2026-017 (18 November 2026) says that under specific conditions an unauthenticated
attacker can use Drupal's `install.php` to reinstall an existing site, leading to takeover or
remote code execution. The Drupal security team saw exploitation from 19 November 2026 19:00 UTC,
and CISA added the CVE to the Known Exploited Vulnerabilities catalog. The advisory gives no
request-level indicators, so this rule targets the one thing every exploit must do: drive the
installer on a site that is already installed.

This detection is the library's demonstration of the CVE workflow: KEV entry → relevance check
(we watch web servers) → telemetry exists (access logs) → rule with tests.

## Detection logic

A request to a path containing `/install.php` that either:

- is a `POST` (the installer's forms and batch steps), or
- carries installer parameters `profile=` or `langcode=` in the query string.

A plain `GET /core/install.php` (which shows "Drupal already installed") is left out: scanners do it
constantly and it does not change anything.

## Triage playbook

1. **Did the site change?** Check for a new `settings.php`, a changed database prefix, a new admin
   account, or the site suddenly showing the installer or a fresh install.
2. **Check the response codes and sizes** for the attacker's requests. A sequence of 200s through
   the batch steps (`op=do_nojs`, `op=finished`) means the installer ran.
3. **Look for code execution**: new PHP files under `sites/default/files`, and web-user shells on
   the host ([DF-0010](../../linux/web-server-spawns-shell/)).
4. **Patch** to 11.4.13, 11.3.22 or 10.6.22. Until then, block `install.php` at the web server
   (Drupal's "securing the installer" guidance) and make `settings.php` read-only for the web user.

## False positives and tuning

- A real installation or a staging rebuild fires. Scope production hosts only, or suppress during
  change windows.
- Scanners sometimes POST to install.php blindly. They still deserve a look if the response was 200.

## Blind spots and evasion

- Exploitation through a different path than the installer forms (if one exists) is not covered.
  The advisory says only "some but not all" paths are blocked by a read-only `settings.php`.
- Sites where `install.php` is renamed or proxied under another path need the path adjusted.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | installer batch `POST`; installer `GET` with `profile=standard` | both fire |
| Sigma negative | plain `GET /core/install.php`; login POST; node page with `langcode=nl` | no alert |
| Wazuh | same lines through the built-in web access decoder | rule 100140 for both installer steps only |

Test events are synthetic: the advisory publishes no exploit traffic. Replace them with lab traffic
from a vulnerable Drupal container once a public reproduction exists.

## References

- Drupal, [SA-CORE-2026-017](https://www.drupal.org/sa-core-2026-017)
- CISA, [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- MITRE ATT&CK, [T1190](https://attack.mitre.org/techniques/T1190/)
