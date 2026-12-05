# DF-0011: SSH password login to an account that has no password

| | |
| --- | --- |
| ATT&CK | [T1078.003 Local Accounts](https://attack.mitre.org/techniques/T1078/003/), [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| CVE | [CVE-2026-123158](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/) (OpenSSH password bypass on Alpine without PAM) |
| Data source | sshd logs plus a per-host list of accounts whose shadow field is `*` |
| Implementations | Sigma, SPL, KQL (manual, watchlist), Elastic, Wazuh (CDB list) |
| Origin | [SSHole: A Password Bypass on an Alpine Jumpbox](https://theguardedkernel.be/articles/sshole-alpine-jumpbox-password-bypass/) |

## Why this detection exists

On affected Alpine systems, OpenSSH without PAM compares the result of musl `crypt()` with the
stored shadow field. For a password longer than 256 bytes, `crypt()` returns the error string `*`;
for an account whose shadow field is literally `*`, the two match and the login succeeds. In the
SSHole Sherlock, `/var/log/messages` shows `Accepted password for adminsvc` at 11:27:08 for an
account that has no password at all. Alpine's advisory recommends exactly this check.

## Detection logic

Fire on `Accepted password for <user>` when `<user>` is on the list of accounts whose shadow field is
`*`. On its own, an accepted password is ordinary; the account context is what makes it impossible.

- **Wazuh** (the production implementation): rule 100110 is a child of the built-in sshd success
  rule 5715 and looks the user up in the CDB list `etc/lists/detectionfoundry/passwordless-accounts`.
  `collect_passwordless_accounts.sh` builds that list from `/etc/shadow`.
- **Sentinel**: the same lookup through a watchlist named `PasswordlessAccounts`.
- **Sigma / SPL / Elastic**: the account list is inline in the rule. The three names are examples
  and must be replaced per environment.

## Triage playbook

1. **Treat it as a confirmed compromise** until proven otherwise: a passwordless account should
   never accept a password.
2. **Check the failed attempt just before**: in the lab, a `Failed password` from the same source
   IP and port came three seconds earlier.
3. **Review the session**: shell history of the account (`.ash_history` on Alpine), files in
   `/tmp`, outbound connections. In SSHole the history showed an internal scan, a script fetch and
   `wget --post-file=/tmp/.devenv` to an external host followed by `shred`.
4. **Contain**: disable password authentication (`PasswordAuthentication no`), restart `sshd`, and
   upgrade OpenSSH (Alpine 3.24: `openssh 10.3_p1-r2` in 3.24.4).

## False positives and tuning

- A stale list is the only expected false positive: the account received a real password after the
  list was built. Rebuild the list on a schedule (for example from your configuration management).

## Blind spots and evasion

- Hosts that are not in the list collection are not protected.
- Systems with PAM or with `PasswordAuthentication no` are not exploitable this way, which is the
  better control. This rule is for finding systems that were already used.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | `Accepted password for adminsvc` from 192.168.72.1 | fires |
| Sigma negative | the failed attempt before it; a `publickey` login for adminsvc; a password login for a normal user | no alert |
| Wazuh | same lines through the built-in sshd decoder, with the CDB list loaded | rule 100110 only for the bypass |

## References

- The Guarded Kernel, [SSHole](https://theguardedkernel.be/articles/sshole-alpine-jumpbox-password-bypass/)
- Alpine Linux, [OpenSSH password authentication bypass](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/)
- OpenSSH, [Release notes 10.6p2](https://www.openssh.org/txt/release-10.6p2)
- Wazuh, [CDB lists](https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html)
