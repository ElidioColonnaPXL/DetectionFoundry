# CVE coverage

Generated 2026-12-05 by `python -m intel.gap_report`. Do not edit by hand.

Exploited vulnerabilities (CISA KEV) in the product classes this library watches (`intel/watchlist.yml`), joined with EPSS and MISP context.

| Status | Meaning |
|---|---|
| covered | a detection in this repo targets the CVE |
| generic | no CVE-specific rule, a generic post-exploitation detection applies |
| gap | nothing in the library would see it |

Sources: CISA KEV (1814 entries)

## Summary

| Watch area | KEV CVEs | Covered | Generic | Gap |
|---|---:|---:|---:|---:|
| Web applications and CMS on Linux | 75 | 3 | 72 | 0 |
| Web-facing file transfer and collaboration servers | 88 | 0 | 88 | 0 |
| Linux remote access | 37 | 1 | 0 | 36 |
| Windows endpoints and servers | 250 | 0 | 250 | 0 |

## Covered by this library

| CVE | Product | KEV | EPSS | Context | Detections |
|---|---|---|---|---|---|
| CVE-2026-109618 | PHP Group PHP | yes | n/a | - | [DF-0009](../detections/web/php-request-startup-oom) |
| CVE-2026-109619 | PHP Group PHP | yes | n/a | - | [DF-0008](../detections/web/php-multipart-worker-exhaustion) |
| CVE-2026-123158 | OpenBSD OpenSSH | yes | n/a | - | [DF-0011](../detections/linux/ssh-password-login-passwordless-account) |
| CVE-2026-132165 | Drupal Core | yes | n/a | - | [DF-0014](../detections/web/drupal-installer-reinstall-attempt) |

## Added to KEV in the last 120 days

| Priority | CVE | Product | Added | EPSS | Context | Status | Detections |
|---:|---|---|---|---|---|---|---|
| 50 | CVE-2026-120705 | OSGeo GeoServer | 2026-11-27 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-123158 | OpenBSD OpenSSH | 2026-11-09 | n/a | - | covered | [DF-0011](../detections/linux/ssh-password-login-passwordless-account) |
| 50 | CVE-2026-124194 | Microsoft Office | 2026-11-10 | n/a | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 50 | CVE-2026-125160 | TYPO3 TYPO3 CMS | 2026-11-30 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-129243 | OSGeo GeoServer | 2026-11-27 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-129448 | Apache Roller | 2026-11-20 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-132165 | Drupal Core | 2026-11-24 | n/a | - | covered | [DF-0014](../detections/web/drupal-installer-reinstall-attempt) |
| 50 | CVE-2026-133275 | Mitel MiCollab | 2026-11-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-133303 | Mitel MiCollab | 2026-11-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-133311 | Mitel MiCollab | 2026-11-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-133323 | Mitel MiCollab | 2026-11-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-133324 | Mitel MiCollab | 2026-11-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-136716 | Drupal Core | 2026-11-27 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 50 | CVE-2026-61500 | Rejetto HTTP File Server (HFS) | 2026-11-30 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2021-3199 | ONLYOFFICE Docs | 2026-10-08 | n/a | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 45 | CVE-2025-39682 | Linux Kernel | 2026-09-18 | n/a | - | gap | - |
| 45 | CVE-2025-39964 | Linux Kernel | 2026-09-18 | n/a | - | gap | - |
| 45 | CVE-2026-109618 | PHP Group PHP | 2026-10-26 | n/a | - | covered | [DF-0009](../detections/web/php-request-startup-oom) |
| 45 | CVE-2026-109619 | PHP Group PHP | 2026-10-26 | n/a | - | covered | [DF-0008](../detections/web/php-multipart-worker-exhaustion) |
| 45 | CVE-2026-119977 | WordPress WordPress Core | 2026-11-03 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-46300 | Linux Kernel | 2026-10-28 | n/a | - | gap | - |
| 45 | CVE-2026-48356 | Adobe Commerce and Magento | 2026-10-27 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-53266 | Linux Kernel | 2026-09-18 | n/a | - | gap | - |
| 45 | CVE-2026-65660 | Microsoft SharePoint | 2026-09-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-71362 | Adobe Commerce and Magento | 2026-09-24 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-75650 | Adobe Commerce and Magento | 2026-09-08 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-81963 | Microsoft Windows | 2026-09-08 | n/a | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 45 | CVE-2026-85706 | GitLab Community Edition and Enterprise Edition | 2026-09-11 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-85880 | Microsoft Windows | 2026-09-08 | n/a | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 45 | CVE-2026-87902 | WordPress Core | 2026-09-25 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 45 | CVE-2026-96951 | Microsoft Windows | 2026-10-13 | n/a | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 45 | CVE-2026-97229 | GitLab Community Edition and Enterprise Edition | 2026-10-29 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 40 | CVE-2022-0995 | Linux Kernel | 2026-08-26 | n/a | - | gap | - |
| 40 | CVE-2026-53362 | Linux Kernel | 2026-08-27 | n/a | - | gap | - |
| 40 | CVE-2026-55040 | Microsoft SharePoint | 2026-08-18 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 40 | CVE-2026-68820 | Microsoft Windows Ancillary Function Driver for WinSock | 2026-08-11 | n/a | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 40 | CVE-2026-73570 | Synacor Zimbra Collaboration Suite (ZCS) | 2026-08-21 | n/a | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |

## Top open gaps (all time)

| Priority | CVE | Product | Added | EPSS | Context |
|---:|---|---|---|---|---|
| 55 | CVE-2017-1000253 | Linux Kernel | 2024-09-09 | n/a | ransomware |
| 55 | CVE-2021-4034 | Red Hat Polkit | 2022-06-27 | n/a | ransomware |
| 55 | CVE-2024-1086 | Linux Kernel | 2024-05-30 | n/a | ransomware |
| 45 | CVE-2025-39682 | Linux Kernel | 2026-09-18 | n/a | - |
| 45 | CVE-2025-39964 | Linux Kernel | 2026-09-18 | n/a | - |
| 45 | CVE-2026-46300 | Linux Kernel | 2026-10-28 | n/a | - |
| 45 | CVE-2026-53266 | Linux Kernel | 2026-09-18 | n/a | - |
| 40 | CVE-2010-3904 | Linux Kernel | 2023-05-12 | n/a | - |
| 40 | CVE-2013-2094 | Linux Kernel | 2022-09-15 | n/a | - |
| 40 | CVE-2013-2596 | Linux Kernel | 2022-09-15 | n/a | - |
| 40 | CVE-2013-6282 | Linux Kernel | 2022-09-15 | n/a | - |
| 40 | CVE-2014-0196 | Linux Kernel | 2023-05-12 | n/a | - |
| 40 | CVE-2014-3153 | Linux Kernel | 2022-05-25 | n/a | - |
| 40 | CVE-2016-5195 | Linux Kernel | 2022-03-03 | n/a | - |
| 40 | CVE-2018-14634 | Linux Kernel | 2026-01-26 | n/a | - |
| 40 | CVE-2019-13272 | Linux Kernel | 2021-12-10 | n/a | - |
| 40 | CVE-2021-22555 | Linux Kernel | 2025-10-06 | n/a | - |
| 40 | CVE-2021-22600 | Linux Kernel | 2022-04-11 | n/a | - |
| 40 | CVE-2021-3156 | Sudo Sudo | 2022-04-06 | n/a | - |
| 40 | CVE-2021-3493 | Linux Kernel | 2022-10-20 | n/a | - |
| 40 | CVE-2021-3560 | Red Hat Polkit | 2023-05-12 | n/a | - |
| 40 | CVE-2022-0185 | Linux Kernel | 2024-08-21 | n/a | - |
| 40 | CVE-2022-0492 | Linux Kernel | 2026-06-02 | n/a | - |
| 40 | CVE-2022-0847 | Linux Kernel | 2022-04-25 | n/a | - |
| 40 | CVE-2022-0995 | Linux Kernel | 2026-08-26 | n/a | - |

Priority = 40 for KEV, +15 known ransomware use, +25 x EPSS percentile, +10 if added in the last 30 days (+5 within 90), +5 MISP sighting, +5 if MISP names an actor or malware.
