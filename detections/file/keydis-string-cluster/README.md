# DF-0004: KeyDis keylogger string cluster

| | |
| --- | --- |
| ATT&CK | [T1056.001 Keylogging](https://attack.mitre.org/techniques/T1056/001/), [T1567 Exfiltration Over Web Service](https://attack.mitre.org/techniques/T1567/) |
| Threat | KeyDis (Hack The Box Sherlock sample) |
| Data source | Files: endpoint scans, mail and web gateway sandboxes, sample repositories |
| Implementations | YARA |
| Origin | [KeyDis: Anatomy of a Windows Keylogger](https://theguardedkernel.be/articles/keydis/) on The Guarded Kernel |

## Why this detection exists

Static analysis of `keydis.exe` (34,304 bytes, SHA-256 `caf4e182…e932f`) showed four strings that
together describe the build: the Discord messages endpoint and bot authorization header it uses
for exfiltration, the RC4 key that protects its bot token, and a leftover XTEA debug format string.

## Detection logic

Match a PE under 200 KB that contains all four ASCII strings. The first two alone would match many
Discord bots; the key and the debug string tie it to this build.

## Triage playbook

1. **Confirm the match** on the file and record path, hash and how it arrived.
2. **Check execution**: process creation for the hash (Sysmon 1 / `DeviceProcessEvents`) and Discord
   DNS lookups from the same binary ([DF-0003](../../windows/discord-dns-from-user-dirs/)).
3. **Assume typed credentials are exposed** if it ran: plan password resets with the user.
4. **Recover the bot token** from the sample (RC4 with the key above, see the article) and report it
   to Discord's Trust & Safety so the channel can be shut down.

## False positives and tuning

- Expected false positives are minimal because of the build-specific key and debug string.
- Matching was validated on the real sample in the original research (YARA-X 1.22.1); here it is
  validated on a synthetic fixture.

## Blind spots and evasion

- A rebuilt, repacked or string-encrypted variant evades it. Treat it as build-specific.
- A match identifies the build, not the operator.

## Validation

| Test | Fixture | Expected |
| --- | --- | --- |
| Positive | PE container with all four strings | match |
| Negative | PE container with only the Discord endpoint and header (a normal bot client) | no match |
| Negative | All four strings in a non-PE text file (for example an analysis report) | no match |

## References

- The Guarded Kernel, [KeyDis: Anatomy of a Windows Keylogger](https://theguardedkernel.be/articles/keydis/)
- VirusTotal, [YARA-X](https://virustotal.github.io/yara-x/)
