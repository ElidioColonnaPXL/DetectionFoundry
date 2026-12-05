# DF-0005: Windows Script Host runs JavaScript from Downloads or Temp

| | |
| --- | --- |
| ATT&CK | [T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/), [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) |
| Threat | FAKEUPDATES / SocGholish and other fake-update droppers |
| Data source | Sysmon Event ID 1, Defender for Endpoint `DeviceProcessEvents`, Security 4688 with command lines |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | [Deceptive Click: Hunting FAKEUPDATES in Google SecOps](https://theguardedkernel.be/articles/deceptive-click-fakeupdates/) on The Guarded Kernel |

## Why this detection exists

In the Deceptive Click investigation, the user downloaded `ChromeSetup_v124.zip` from a fake update
page and opened `ChromeSetup.js` inside it. Explorer extracted the script to
`AppData\Local\Temp\Temp1_ChromeSetup_v124.zip\` and `wscript.exe` ran it. That step is the moment
the user turns a web lure into code execution, and it happens before any payload is downloaded.

## Detection logic

Fire when `wscript.exe` or `cscript.exe` runs a `.js` or `.jse` file whose path contains
`\Downloads\` or `\AppData\Local\Temp\`. Logon scripts from `NETLOGON` and scripts in system folders
do not match. `node.exe` running JavaScript is out of scope: developers do that all day.

## Triage playbook

1. **Read the command line** and get the script itself from the path (or from the ZIP in
   Downloads). FAKEUPDATES scripts are obfuscated JScript that beacon to a compromised site.
2. **Find the download**: proxy logs for a `.zip` fetched shortly before, and its referrer. In the
   original case the referrer exposed the lure site.
3. **Check children of the script host**: PowerShell, `cmd.exe` or `curl` within minutes is the
   next stage ([DF-0006](../script-host-powershell-download-execute/)).
4. **Contain** the host if the script made network connections or spawned children. FAKEUPDATES
   access is sold to ransomware operators, so treat it as a pre-ransomware foothold.

## False positives and tuning

- Some internal tools and installers run `.js` helpers from Temp. Exclude them by script path
  plus signer of the parent process, never by the whole Temp folder.
- Consider blocking at the source: setting the default handler for `.js` to Notepad stops this
  class of attack.

## Blind spots and evasion

- Other script types (`.vbs`, `.wsf`, `.hta`) are not covered here.
- Copying the script elsewhere first, or launching it through `mshta`, evades the path condition.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | WScript opening `ChromeSetup.js` from a ZIP in Temp; cscript running a `.js` from Downloads | both fire |
| Sigma negative | `slmgr.vbs`; NETLOGON logon script; `node.exe` running JavaScript from Downloads | no alert |
| Wazuh | `tests/wazuh.yml` | rule 100050 only for the FAKEUPDATES script |

Test events are synthetic, rebuilt from the case details in the article (host names and user from
the exercise environment).

## References

- The Guarded Kernel, [Deceptive Click](https://theguardedkernel.be/articles/deceptive-click-fakeupdates/)
- Mandiant, [Head Fake: Tackling Disruptive Ransomware Attacks](https://cloud.google.com/blog/topics/threat-intelligence/head-fake-tackling-disruptive-ransomware-attacks)
- MITRE ATT&CK, [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/)
