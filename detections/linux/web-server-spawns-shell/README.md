# DF-0010: Web server process or account starts a shell or network tool

| | |
| --- | --- |
| ATT&CK | [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/), [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| CVE context | Post-exploitation for PHP2Shell (CVE-2026-109618/109619) and Drupal CVE-2026-132165 ([DF-0014](../../web/drupal-installer-reinstall-attempt/)) |
| Data source | Sysmon for Linux Event 1, Elastic Defend / Auditbeat, ASIM process events; auditd for Wazuh |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | [Inside PHP2Shell](https://theguardedkernel.be/articles/inside-php2shell-multipart-oom-reverse-shell/), candidate rule C |

## Why this detection exists

Exploits against web applications differ; what they do next does not. In the PHP2Shell case the
server opened `192.168.72.50:55914 → 192.168.72.1:4444` and the stream showed a `www-data` shell
prompt, followed by `uname -a`, `ps aux` and a `find` for SQLite files. Whatever the entry bug, a
web server that starts a shell is the most reliable host-side signal that code execution happened.

## Detection logic

Fire when the new process is a shell or relay tool (`sh`, `bash`, `dash`, `zsh`, `nc`/`ncat`
variants, `socat`) **and** either the parent is a web server (`apache2`, `httpd`, `nginx`,
`lighttpd`, `php-fpm*`) or the process runs as a web server account (`www-data`, `apache`, `nginx`,
`http`). `sh -c sendmail` from PHP's `mail()` is filtered out.

The Wazuh version uses auditd, which records the executable and uid but not the parent image. It
therefore keys on uid 33 (`www-data`) and 48 (`apache`) and needs an execve audit rule for those
uids (see the comment in `wazuh.xml`).

## Triage playbook

1. **Read the command line.** `bash -i >& /dev/tcp/...`, `nc -e`, `python -c 'import pty'` are
   reverse-shell patterns. Note the destination IP and port.
2. **Find the request that caused it**: web access logs for the same second, especially POSTs to
   unusual paths, uploads, or the patterns in DF-0008/DF-0009/DF-0014.
3. **List what the web user touched**: files read (`.env`, `settings.php`, SQLite databases),
   files written under the web root (new `.php` files are web shells) and cron entries.
4. **Contain**: isolate the server, keep logs and memory, rotate secrets the application could
   read (database credentials, API keys).

## False positives and tuning

- Some PHP applications legitimately call `exec()` through a shell (backup plugins, PDF
  generators). Add filters on the full `CommandLine` of known jobs, never on the parent alone.
- Hosting control panels run maintenance as the web user. Scope those hosts separately.

## Blind spots and evasion

- Running commands without a shell (for example PHP `proc_open` with a direct binary, or Python
  inside the web process) is not covered. Pair it with outbound-connection rules for the web user.
- In containers, the process tree may be visible only from the container runtime.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | apache2 → dash reverse shell; php-fpm → ncat; `apache` user running bash under python | all fire |
| Sigma negative | `sh -c sendmail` from apache2; php-fpm → ImageMagick; cron → bash as root | no alert |
| Wazuh | auditd SYSCALL lines through the built-in auditd decoder | rule 100100 only for the www-data shell |

## References

- The Guarded Kernel, [Inside PHP2Shell](https://theguardedkernel.be/articles/inside-php2shell-multipart-oom-reverse-shell/)
- MITRE ATT&CK, [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- Wazuh, [Monitoring system calls with auditd](https://documentation.wazuh.com/current/user-manual/capabilities/system-calls-monitoring/audit-configuration.html)
