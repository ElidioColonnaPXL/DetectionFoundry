# DF-0012: Suspicious process opens LSASS memory

| | |
| --- | --- |
| ATT&CK | [T1003.001 OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) |
| Threat | Mimikatz, procdump, `comsvcs.dll` MiniDump, nanodump and most credential dumpers |
| Data source | Sysmon Event ID 10, Defender for Endpoint `DeviceEvents` (`OpenProcessApiCall`) |
| Implementations | Sigma, SPL, KQL (manual), Elastic, Wazuh |
| Origin | High-impact technique, library baseline |

## Why this detection exists

LSASS holds NTLM hashes, Kerberos tickets and sometimes clear-text credentials for every user who
logged on. Reading its memory is the most common credential-access step in ransomware and APT
intrusions. Any tool that does it has to open a handle to `lsass.exe` with memory-read rights,
which Sysmon Event 10 records.

## Detection logic

Fire when the target is `lsass.exe` and either:

- the granted access is one of the masks dumpers use (`0x1010`, `0x1410`, `0x1438`, `0x143a`,
  `0x1fffff`, `0x1f3fff`; all include `PROCESS_VM_READ` 0x10), or
- the call trace passes through `dbghelp.dll` or `dbgcore.dll` (`MiniDumpWriteDump`).

Defender and the Windows components that legitimately open LSASS (`wininit`, `csrss`, `lsm`,
`WmiPrvSE`) are filtered. `0x1000` (query limited information) is common and not included.

**Wazuh note.** The Wazuh ruleset already has LSASS rules (92900+) under the same parent, and Wazuh
follows only the first matching sibling. Rule 100120 catches events the built-ins do not claim and
rule 100121 is a child of the built-in detections, so every matching event carries DF-0012 either
way. The replay test proves both paths. The Wazuh rules key on access masks only; `CallTrace` is
too long and variable for reliable PCRE matching there.

## Triage playbook

1. **Identify the source process**: path, signer, hash, parent and command line (Sysmon Event 1).
   `rundll32.exe ... comsvcs.dll, MiniDump` or anything in `Users\Public`/`Temp` is malicious until
   proven otherwise.
2. **Look for a dump file** written right after (Sysmon Event 11: `.dmp`, or any file written by the
   source process), and whether it left the host.
3. **Scope the blast radius**: which accounts had sessions on this host? Those credentials must be
   considered stolen. Prioritise admin and service accounts.
4. **Contain and reset**: isolate the host, reset exposed passwords, and invalidate Kerberos tickets
   (reset `krbtgt` twice if a domain admin was exposed).

## False positives and tuning

- EDR, antivirus, backup and password-management agents open LSASS. Add them to the filter by
  full path **and** signer; a path-only filter is an easy bypass.
- Enable LSA protection (RunAsPPL) and Credential Guard. They block most dumpers and make any
  remaining hit more significant.

## Blind spots and evasion

- Handle duplication from another process, direct syscalls and dumping from a kernel driver can
  avoid the Event 10 pattern.
- Sysmon must be configured to log process access to `lsass.exe`; many configs exclude Event 10
  entirely because it is noisy.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | Unknown binary in `Users\Public` with `0x1010`; rundll32 with `0x1fffff` and a `dbgcore` call trace | both fire |
| Sigma negative | Defender `MsMpEng.exe` with `0x1410`; svchost with `0x1000`; wininit with full access | no alert |
| Wazuh | three replayed events | 100121 (built-in path), 100120 (own path), nothing for Defender |

## References

- MITRE ATT&CK, [T1003.001](https://attack.mitre.org/techniques/T1003/001/)
- Microsoft, [Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- Microsoft, [Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
