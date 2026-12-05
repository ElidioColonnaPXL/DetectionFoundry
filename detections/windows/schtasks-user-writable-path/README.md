# DF-0013: Scheduled task created to run from a user-writable folder

| | |
| --- | --- |
| ATT&CK | [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| Threat | Commodity loaders, RATs and hands-on-keyboard operators |
| Data source | Sysmon Event ID 1, Defender for Endpoint `DeviceProcessEvents` |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | High-impact technique, library baseline |

## Why this detection exists

Scheduled tasks are one of the most used persistence mechanisms because they survive reboots, can
run as SYSTEM, and a per-user task needs no admin rights. Legitimate software installs its binaries
in `Program Files`, which standard users cannot write to. A task that launches something from
`AppData`, `Temp`, `Users\Public` or `ProgramData` points at a location any process running as the
user could have dropped.

## Detection logic

`schtasks.exe` (by image name or `OriginalFileName`, so a renamed copy still matches) with `/create`
and a command line that references one of those folders or their environment variables
(`%AppData%`, `%Temp%`, ...). The Wazuh rule uses the same three conditions.

## Triage playbook

1. **Read the task**: name, trigger (`/sc minute` with a short interval is a beacon pattern), run-as
   account, and the `/tr` action. Task names often imitate Microsoft or OneDrive.
2. **Get the payload** from the `/tr` path: hash, signer, creation time, and which process wrote it.
3. **Check the parent**: here an installer running from Temp created the task, which is typical of
   a loader's first run.
4. **Confirm on the host**: `schtasks /query /tn <name> /xml` or Security Event 4698 for the full task
   definition (COM-created tasks do not use `schtasks.exe`).
5. **Remove and scope**: delete the task, quarantine the payload, and search for the same task name
   or payload hash on other hosts.

## False positives and tuning

- Some per-user updaters (meeting, chat and browser clients) live in `AppData` and register tasks.
  Exclude them by task name **and** signed payload path.
- Deployment tools that stage in `ProgramData` should be excluded by parent process and signer.

## Blind spots and evasion

- Tasks created through the Task Scheduler COM API, PowerShell `Register-ScheduledTask` or by writing
  the task XML directly do not start `schtasks.exe`. Cover those with Security 4698 or registry
  monitoring of `TaskCache`.
- A payload placed in a writable folder outside this list (for example a world-writable directory
  under `C:\`) evades it.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | fake "OneDrive Standalone Update" task to AppData every 15 min; SYSTEM task running a hidden PowerShell script from `Users\Public` | both fire |
| Sigma negative | `schtasks /query`; nightly backup task in `Program Files` | no alert |
| Wazuh | `tests/wazuh.yml` | rule 100130 only for the AppData task |

## References

- MITRE ATT&CK, [T1053.005](https://attack.mitre.org/techniques/T1053/005/)
- Microsoft, [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)
