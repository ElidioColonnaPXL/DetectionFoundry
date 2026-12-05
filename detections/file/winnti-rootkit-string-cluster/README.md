# DF-0002: Winnti RevivalStone rootkit string cluster

| | |
| --- | --- |
| ATT&CK | [T1014 Rootkit](https://attack.mitre.org/techniques/T1014/) |
| Threat | Winnti / APT41 (RevivalStone campaign) |
| Data source | Files: endpoint scans, sample repositories, memory dumps |
| Implementations | YARA |
| Origin | [Tracking Winnti](https://theguardedkernel.be/articles/tracking-winnti/) on The Guarded Kernel |

## Why this detection exists

LAC's RevivalStone report describes a Winnti kernel rootkit that hides C2 traffic by registering
an NDIS protocol named `IPSecMiniPort` and communicating with user mode through the `\Device\Beep`
device. Those strings together are a useful triage signal when you hunt across driver files or
analyse a suspected sample.

## Detection logic

Match files under 5 MB that contain all three strings: `IPSecMiniPort` as UTF-16LE, `NDIS.SYS` as
ASCII, and `\Device\Beep` as UTF-16LE. Requiring all three keeps it away from ordinary network
filter drivers, which reference NDIS and sometimes the Beep device but not this protocol name.

## Triage playbook

1. **Identify the file**: path, hash, signer, compile time, and whether it is loaded as a driver
   (Sysmon Event 6, `DeviceEvents` with `ActionType == "DriverLoad"`).
2. **Check prevalence** of the hash across the fleet and in VirusTotal. A unique, unsigned driver
   with this string set is high priority.
3. **Look for the user-mode half**: the RevivalStone chain starts with `svchost.exe` loading
   `TSMSISrv.dll` ([DF-0001](../../windows/winnti-tsmsisrv-sideload/)). Check the same host.
4. **Escalate** to incident response if the file is a loaded driver. Kernel rootkits make live
   response unreliable: collect a memory image before remediation.

## False positives and tuning

- The rule is a research triage rule. It has not been run against a large benign driver corpus,
  so no false-positive rate is claimed.
- If a legitimate driver matches, add an exclusion by hash in the scanning platform, not in the rule.

## Blind spots and evasion

- Any change to the three strings (renaming the protocol, encrypting strings, packing) evades it.
- It describes the reported build only. It says nothing about who operates the sample.

## Validation

| Test | Fixture | Expected |
| --- | --- | --- |
| Positive | PE container with the three strings in the right encodings | match |
| Negative | NDIS filter driver strings without `IPSecMiniPort` | no match |
| Negative | All three strings, but `IPSecMiniPort` as ASCII text | no match (encoding matters) |

Fixtures are built at test time from `tests/yara.yml` into a minimal, non-executable PE container.
No malware is stored in this repository.

## References

- LAC, [RevivalStone: Winnti group attack campaign](https://www.lac.co.jp/lacwatch/report/20250213_004283.html)
- MITRE ATT&CK, [T1014 Rootkit](https://attack.mitre.org/techniques/T1014/)
- The Guarded Kernel, [Tracking Winnti](https://theguardedkernel.be/articles/tracking-winnti/)
