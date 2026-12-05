# DF-0009: PHP memory exhausted during request startup

| | |
| --- | --- |
| ATT&CK | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| CVE | [CVE-2026-109618](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w) (PHP RCE via OOM corruption) |
| Data source | Apache `error.log` (mod_php) or PHP-FPM error log |
| Implementations | Sigma, SPL, KQL (manual), Elastic, Wazuh |
| Origin | [Inside PHP2Shell](https://theguardedkernel.be/articles/inside-php2shell-multipart-oom-reverse-shell/), candidate rule B |

## Why this detection exists

CVE-2026-109618 is an out-of-memory exit while PHP is still initialising request data, followed by
cleanup that trusts the half-built state. In the dOOMs Day Sherlock the trigger is visible in
`error.log` at 08:42:59 UTC: `Allowed memory size of 134217728 bytes exhausted ... in Unknown on
line 0`. "Unknown on line 0" is the tell: the limit was hit before any PHP script line executed.

## Detection logic

Match error-log messages that contain `Allowed memory size of`, `exhausted` and
`in Unknown on line 0` together. An OOM inside an application script names the script and line,
so it does not match. The `Input variables exceeded` warning that preceded the OOM in the lab is
common on its own and is kept out of the rule (see the negative test).

## Triage playbook

1. **Correlate by client and worker PID**: the same client IP sending a burst of POSTs
   ([DF-0008](../php-multipart-worker-exhaustion/)) or the same PID later crashing with
   `AH00052 ... segmentation fault` is a strong exploitation pattern.
2. **Check responses** to that client in the next seconds for an abnormally large
   `Set-Cookie: PHPSESSID` (heap disclosure). This needs response-header logging at a proxy.
3. **Check the host** for web-user shells and outbound connections
   ([DF-0010](../../linux/web-server-spawns-shell/)).
4. **Patch and restart workers**: fixed releases are 8.2.35, 8.3.36, 8.4.27 and 8.5.12. Until then,
   limit multipart and request body size at the web server or proxy.

## False positives and tuning

- A legitimate user uploading a very large file to a server with a small `memory_limit` can trigger
  the same message. Those come with a normal request pattern and do not repeat from one client.
- If it fires often for benign uploads, raise severity only when the same client also triggers
  DF-0008 within five minutes.

## Blind spots and evasion

- Needs PHP errors in a collected log. `display_errors` to the client only, or `log_errors=Off`,
  leaves nothing to detect.
- Other exploitation paths for the same bug may crash without an OOM message.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | The 08:42:59 OOM line from the lab | fires |
| Sigma negative | The `Input variables exceeded` warning; an OOM inside `export.php` line 212 | no alert |
| Wazuh | `tests/wazuh.yml` through the built-in Apache error decoder | rule 100090 only for the startup OOM |

## References

- The Guarded Kernel, [Inside PHP2Shell](https://theguardedkernel.be/articles/inside-php2shell-multipart-oom-reverse-shell/)
- PHP, [GHSA-w8hw-w9fx-j79w: RCE via OOM corruption](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
- PHP, [Security advisory, 21 October 2026](https://www.php.net/?p=6507)
