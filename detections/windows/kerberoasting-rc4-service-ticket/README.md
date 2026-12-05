# DF-0007: Kerberos service ticket requested with RC4 encryption

| | |
| --- | --- |
| ATT&CK | [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) |
| Threat | Hands-on-keyboard intrusions after initial access (seen after FAKEUPDATES in the source case) |
| Data source | Windows Security 4769 on domain controllers |
| Implementations | Sigma, SPL, KQL (manual), Elastic, Wazuh |
| Origin | [Deceptive Click](https://theguardedkernel.be/articles/deceptive-click-fakeupdates/) on The Guarded Kernel |

## Why this detection exists

Any domain user can request a service ticket for any SPN. Part of that ticket is encrypted with the
service account's password hash, so an attacker can take it offline and crack it. Tools such as
Rubeus and `GetUserSPNs.py` ask for RC4-HMAC (`0x17`) tickets because they crack far faster than AES.
In the Deceptive Click case a 4769 for `MSSQLSvc/CYM-DB-01.cymbal.corp:1433` was followed by a
`svc_backup` logon from the same workstation.

## Detection logic

Successful 4769 (`Status 0x0`) with `TicketEncryptionType 0x17`, excluding computer accounts
(service names ending in `$`) and `krbtgt`. In a domain where AES is the default, RC4 tickets for
user-account services are rare enough to review.

## Triage playbook

1. **Who asked and from where?** `TargetUserName` and `IpAddress`. A workstation user asking for an
   SQL or backup SPN they never use is the classic pattern.
2. **How many?** Count distinct `ServiceName` values from that requester in the last hour. Several
   SPNs within minutes is a strong Kerberoasting signal; one can be legitimate.
3. **Check the account behind the SPN**: password age, privileges, and whether it supports AES
   (`msDS-SupportedEncryptionTypes`).
4. **Look forward in time** for logons by that service account from unusual hosts (4624), which
   would indicate the password was cracked.
5. **Respond** by rotating the service account password to a long random value (or moving to a
   gMSA) and investigating the requesting host.

## False positives and tuning

- Old applications and some appliances still only support RC4. List those service names and
  suppress by `ServiceName` + `IpAddress` pair, not by service name alone.
- The best long-term fix is to remove RC4 from `msDS-SupportedEncryptionTypes` on service accounts,
  which also makes this rule quieter and stronger.

## Blind spots and evasion

- Attackers who request AES tickets (`/aes` in Rubeus) evade it, at the cost of slower cracking.
  Pair this rule with a volume-based rule on distinct SPNs per requester.
- Requires "Audit Kerberos Service Ticket Operations" on every domain controller.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | RC4 ticket for `svc_sql` requested from the compromised workstation | fires |
| Sigma negative | AES ticket for the same SPN; RC4 ticket for a computer account; failed request (`0x1b`) | no alert |
| Wazuh | `tests/wazuh.yml` | rule 100070 only for the RC4 user-SPN ticket |

The Sentinel query is hand-written because the 4769 fields are only available after parsing
`SecurityEvent.EventData`.

## References

- MITRE ATT&CK, [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- Microsoft, [Event 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- The Guarded Kernel, [Deceptive Click](https://theguardedkernel.be/articles/deceptive-click-fakeupdates/)
