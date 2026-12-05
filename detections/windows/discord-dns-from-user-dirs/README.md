# DF-0003: Discord DNS query from a Downloads or Temp directory

| | |
| --- | --- |
| ATT&CK | [T1567 Exfiltration Over Web Service](https://attack.mitre.org/techniques/T1567/) |
| Threat | KeyDis keylogger and other Discord-API stealers |
| Data source | Sysmon Event ID 22, Defender for Endpoint `DeviceEvents` (`DnsQueryResponse`) |
| Implementations | Sigma, SPL, KQL (manual), Elastic, Wazuh |
| Origin | [KeyDis: Anatomy of a Windows Keylogger](https://theguardedkernel.be/articles/keydis/) on The Guarded Kernel |

## Why this detection exists

KeyDis sends captured keystrokes to a Discord channel through the bot API
(`/api/v10/channels/%s/messages`). Many commodity stealers do the same because Discord traffic is
encrypted, trusted and rarely blocked. Before the first HTTPS request, the malware has to resolve
`discord.com`, and Sysmon records which executable asked. Stealers typically run from where they
landed: the Downloads folder or a Temp folder an archive was unpacked into.

## Detection logic

Fire when the queried name is exactly `discord.com` (with or without the trailing dot) and the
requesting executable sits under `\Downloads\` or `\AppData\Local\Temp\`. Installed Discord
clients run from `AppData\Local\Discord\` and do not match. Subdomains such as
`cdn.discordapp.com` are deliberately out of scope: they are used for file hosting and would make
the rule noisy.

## Triage playbook

1. **Identify the executable**: hash, signer, original file name, and how it arrived (browser
   download, mail attachment, archive). Check `Zone.Identifier` if the file still exists.
2. **Look for keylogging behaviour** on the host around the same time: `SetWindowsHookEx`-style API
   use is invisible to Sysmon, but look for persistence (Run keys, scheduled tasks) and for the same
   process reading browser profile folders.
3. **Check the network side**: proxy or firewall logs for HTTPS to `discord.com` from that host,
   especially regular `POST` requests to `/api/v*/channels/*/messages`.
4. **Ask the user** whether they run a portable Discord client or a bot they built.
5. **Escalate** if the binary is unknown and unsigned and there is any outbound Discord traffic.
   Reset credentials typed on the host after containment.

## False positives and tuning

- Portable Discord clients, game launchers and hobby bots run from Downloads. Tune by signer or
  hash, not by folder.
- Severity is `low` by design. It is meant as a hunting lead or as one signal in a risk-based
  alerting model.

## Blind spots and evasion

- A cached DNS answer produces no new query event.
- Running from another directory, or using a different web service, evades it.
- DNS over HTTPS inside the malware bypasses Windows DNS logging entirely.

## Validation

| Test | Data | Expected |
| --- | --- | --- |
| Sigma positive | KeyDis in Downloads; unpacked tool in Temp with mixed-case `Discord.com.` | both fire |
| Sigma negative | installed Discord client; Downloads installer resolving Google; Downloads tool resolving `cdn.discordapp.com` | no alert |
| Wazuh | `tests/wazuh.yml` replayed with `wazuh-logtest` | rule 100030 only for the Downloads binary |

The Sentinel query is hand-written (`queries/sentinel.kql`) because the Defender XDR conversion
pipeline has no `dns_query` mapping. The original article validated the Sigma rule and its SPL
conversion with pySigma; the malware was never executed.

## References

- The Guarded Kernel, [KeyDis: Anatomy of a Windows Keylogger](https://theguardedkernel.be/articles/keydis/)
- MITRE ATT&CK, [T1567](https://attack.mitre.org/techniques/T1567/)
- Microsoft, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
