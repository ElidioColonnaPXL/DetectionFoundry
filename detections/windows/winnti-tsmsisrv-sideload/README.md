# DF-0001: TSMSISrv or TSVIPSrv DLL loaded by svchost

| | |
| --- | --- |
| ATT&CK | [T1574.001 Hijack Execution Flow: DLL](https://attack.mitre.org/techniques/T1574/001/) |
| Threat | Winnti / APT41 (RevivalStone campaign) |
| Data source | Sysmon Event ID 7, Defender for Endpoint `DeviceImageLoadEvents` |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | [Tracking Winnti](https://theguardedkernel.be/articles/tracking-winnti/) on The Guarded Kernel |

## Why this detection exists

The Remote Desktop Configuration service (`SessionEnv`, hosted in `svchost.exe`) tries to load
`TSMSISrv.dll` and `TSVIPSrv.dll` from `System32`. Windows does not ship either file, so the load
normally fails silently. An attacker with write access to `System32` can drop a DLL with that
name and get code execution as `SYSTEM` every time the service starts. This is a "phantom DLL"
hijack, documented by SpecterOps in 2019 and used by Winnti in the RevivalStone campaign (LAC, 2025).

## Detection logic

Fire when `svchost.exe` successfully loads a module whose file name is `TSMSISrv.dll` or
`TSVIPSrv.dll`, wherever it sits. A successful load is the important part: the failed probe
does not create an image-load event, so on a clean host this rule should never fire.

## Triage playbook

1. **Confirm the file.** Get the hash, size, compile time and signature of the loaded DLL. A
   Microsoft-signed copy would be unexpected; anything unsigned is a strong signal.
2. **Find when it arrived.** Look for Sysmon Event 11 (file create) or `DeviceFileEvents` for the
   DLL path, and note the process that wrote it. That process is your next pivot.
3. **Check the service.** Was `SessionEnv` recently set to auto-start or restarted? Look for
   System event 7040/7045 and `sc.exe`/registry changes under
   `HKLM\SYSTEM\CurrentControlSet\Services\SessionEnv`.
4. **Look for follow-on activity** from `svchost.exe -k netsvcs -s SessionEnv`: network
   connections (Event 3), child processes (Event 1) and other DLL loads from unusual paths.
5. **Scope.** Search the same hash and DLL names across all hosts.
6. **Escalate** as a likely persistence mechanism if the DLL is unsigned or written by anything
   other than an approved deployment tool. Isolate the host before removing the DLL.

## False positives and tuning

- Expected: almost none. The negative test case covers a researcher loading a proof-of-concept
  copy from a lab folder with a non-svchost process, which does not fire.
- Red-team exercises reuse this hijack on purpose. Suppress by host and exercise window, never by
  file name.

## Blind spots and evasion

- Needs Sysmon Event 7, which is noisy and often filtered out. Keep a rule in your Sysmon config
  that always logs these two DLL names.
- Only covers these two phantom DLLs. Other service phantom DLLs (for example `wlbsctrl.dll`)
  need their own entries. SigmaHQ's broader rule `image_load_side_load_non_existent_dlls` covers
  more names at the cost of more tuning.
- An attacker who renames the service binary or loads the DLL through a different host process is
  not covered here.

## Validation

| Test | Data | Result expected |
| --- | --- | --- |
| Sigma positive | `tests/sigma_positive.json`: svchost loads TSMSISrv.dll and tsvipsrv.dll (case varies) | both fire |
| Sigma negative | `tests/sigma_negative.json`: svchost loads termsrv.dll; procmon loads a PoC copy | no alert |
| Wazuh | `tests/wazuh.yml`, replayed with `wazuh-logtest` | rule 100010 on the planted DLL only |

Test events are synthetic, modelled on Sysmon Event 7 fields. Replace them with a capture from your
lab once you reproduce the hijack (copy any signed DLL to `System32\TSMSISrv.dll` and restart
`SessionEnv`).

## References

- LAC, [RevivalStone: Winnti group attack campaign](https://www.lac.co.jp/lacwatch/report/20250213_004283.html)
- SpecterOps, [Lateral Movement: SCM and DLL Hijacking Primer](https://posts.specterops.io/lateral-movement-scm-and-dll-hijacking-primer-d2f61e8ab992)
- MITRE ATT&CK, [T1574.001](https://attack.mitre.org/techniques/T1574/001/)
- The Guarded Kernel, [Tracking Winnti](https://theguardedkernel.be/articles/tracking-winnti/)
