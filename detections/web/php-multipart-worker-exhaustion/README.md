# DF-0008: Burst of empty PHP POST responses from one client

| | |
| --- | --- |
| ATT&CK | [T1499 Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/), [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| CVE | [CVE-2026-109619](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp) (PHP stale global state, used in the PHP2Shell chain) |
| Data source | Apache / Nginx access logs (combined format) |
| Implementations | Sigma (base rule + correlation), SPL, KQL (manual), Elastic ES\|QL (manual), Wazuh (frequency rule) |
| Origin | [Inside PHP2Shell](https://theguardedkernel.be/articles/inside-php2shell-multipart-oom-reverse-shell/), candidate rule A |

## Why this detection exists

In the dOOMs Day Sherlock the attacker opened 149 chunked multipart `POST /index.php` requests with
the boundary `ZZZZZZZZZZ`, one per Apache prefork worker. The access log shows each one completing
with `200` and zero response bytes. Holding the pool lets the attacker steer the following requests
(the OOM trigger and the heap leak) to workers they had prepared. CVE-2026-109619 depends on the
producer and consumer requests reaching the same worker, so this burst is the setup step.

## Detection logic

A Sigma **correlation** rule:

1. Base rule `df_php_empty_post_response`: `POST` to a URL containing `.php`, status `200`, `0` bytes.
2. Correlation: 40 or more base events from the same client IP (`c-ip`) within 30 seconds.

The threshold is deliberately well below the 149 workers seen in the lab. It should sit at roughly a
quarter of your `MaxRequestWorkers`. The Wazuh version uses a frequency rule (`frequency="40"
timeframe="30"` with `<same_srcip/>`).

## Triage playbook

1. **Check server health** at the same time: Apache `AH00161` (server reached MaxRequestWorkers)
   and `AH00052` (child exited with signal 11) in `error.log`.
2. **Look for the next stage** from the same client within minutes: PHP request-startup OOM errors
   ([DF-0009](../php-request-startup-oom/)) and abnormally large `Set-Cookie: PHPSESSID` responses.
3. **Look for post-exploitation**: the web server user starting a shell or opening outbound
   connections ([DF-0010](../../linux/web-server-spawns-shell/)).
4. **Check the PHP version** against the fixed releases in the PHP advisory (8.2.35, 8.3.36,
   8.4.27, 8.5.12) and restart all workers after patching.
5. **Contain**: block the client at the edge and preserve access logs, error logs and any PCAP.

## False positives and tuning

- Health checks and uptime monitors often POST to an empty PHP endpoint. The negative test covers a
  Kubernetes probe at a lower rate; exclude known monitor IPs by source and user agent together.
- Load tests will fire. Suppress them by source and change window.

## Blind spots and evasion

- An access log line is written when a request completes. While uploads are still holding workers
  there is nothing to count yet, so this rule can fire late. Connection-level telemetry
  (`mod_status`, a reverse proxy) sees occupation earlier.
- Spreading requests over several source IPs defeats the per-client grouping. Add a server-wide
  variant grouped by host if your traffic allows it.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma correlation positive | 45 empty `POST /index.php` from 192.168.72.1 in about 7 seconds | fires |
| Sigma correlation negative | 12 empty health-check POSTs in 24 s; 50 normal login POSTs with a 4.5 KB body | no alert |
| Wazuh | 45 / 12 / 50 replayed lines in one logtest session each | 100081 only for the attacker burst |

The correlation is tested by running the pySigma SQLite translation of the correlation itself, so the
time window and group-by are exercised, not only the base rule.

## References

- The Guarded Kernel, [Inside PHP2Shell](https://theguardedkernel.be/articles/inside-php2shell-multipart-oom-reverse-shell/)
- PHP, [GHSA-6wmf-4rv5-p3rp: RCE via stale global state](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)
- Sigma, [Correlation rules](https://sigmahq.io/docs/meta/correlations.html)
