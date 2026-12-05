# DF-0006: Script host launches PowerShell that downloads and starts a file

| | |
| --- | --- |
| ATT&CK | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) |
| Threat | FAKEUPDATES / SocGholish second stage; generic JScript and VBScript droppers |
| Data source | Sysmon Event ID 1, Defender for Endpoint `DeviceProcessEvents` |
| Implementations | Sigma, SPL, KQL, Elastic, Wazuh |
| Origin | [Deceptive Click](https://theguardedkernel.be/articles/deceptive-click-fakeupdates/), "Layer 2" detection |

## Why this detection exists

At 19:55:50Z in the Deceptive Click case, `wscript.exe` running `ChromeSetup.js` started a hidden
PowerShell that downloaded `d27e15eb.png`, saved it as `d27e15eb.exe` in Temp and launched it. The
`.png` extension did not matter; the parent-child pair and the download-then-run command line did.
This rule is the portable version of the article's YARA-L "layer 2" draft.

## Detection logic

All four conditions must hold:

1. Parent is `wscript.exe` or `cscript.exe`.
2. Child is `powershell.exe` or `pwsh.exe`.
3. The command line downloads something (`Invoke-WebRequest`/`iwr`, `Net.WebClient`,
   `DownloadFile`/`DownloadString`, BITS, `Invoke-RestMethod`/`irm`).
4. The command line executes something (`Start-Process`/`saps`, `Invoke-Expression`/`iex`).

Requiring both download and execute keeps legitimate logon scripts that merely call PowerShell
out of the alert.

## Triage playbook

1. **Extract the URL and output path** from the command line. Check the URL's domain age and
   reputation, and pull the downloaded file if it is still on disk.
2. **Walk up the tree**: the grandparent script ([DF-0005](../script-host-js-from-user-dirs/)) and
   the browser download that delivered it.
3. **Walk down the tree**: what did the downloaded binary do? In the original case it injected a
   remote thread into a SYSTEM `svchost.exe` (Sysmon Event 8), then ran `net` and `nltest`.
4. **Check identity activity** from the host in the next hours: 4769 ticket requests
   ([DF-0007](../kerberoasting-rc4-service-ticket/)) and new service-account logons.
5. **Isolate** the host. This is high severity: code has already been fetched and started.

## False positives and tuning

- Old deployment tooling sometimes uses VBScript to bootstrap a PowerShell installer. Exclude it by
  exact script path and signer, and keep the exclusion list in version control.
- The negative tests show two common benign shapes: a NETLOGON VBScript calling a local script, and
  a management agent that downloads and starts an MSI (different parent).

## Blind spots and evasion

- Obfuscated command lines (string concatenation, `-EncodedCommand`) hide the keywords. Pair this
  with PowerShell Script Block Logging (Event 4104), which records the decoded script.
- Using `mshta`, `rundll32` or `curl.exe` as the downloader avoids the PowerShell child condition.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | The FAKEUPDATES `iwr` + `Start-Process` command; a cscript-launched `IEX (New-Object Net.WebClient).DownloadString(...)` cradle | both fire |
| Sigma negative | NETLOGON logon script; endpoint-management agent installing an MSI | no alert |
| Wazuh | `tests/wazuh.yml` | rule 100060 on the FAKEUPDATES command only |

## References

- The Guarded Kernel, [Deceptive Click](https://theguardedkernel.be/articles/deceptive-click-fakeupdates/)
- MITRE ATT&CK, [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1105](https://attack.mitre.org/techniques/T1105/)
