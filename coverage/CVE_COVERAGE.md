# CVE coverage

Generated 2026-12-07 by `python -m intel.gap_report`. Do not edit by hand.

Exploited vulnerabilities (CISA KEV) in the product classes this library watches (`intel/watchlist.yml`), joined with EPSS and MISP context.

| Status | Meaning |
|---|---|
| covered | a detection in this repo targets the CVE |
| generic | no CVE-specific rule, a generic post-exploitation detection applies |
| gap | nothing in the library would see it |

Sources: CISA KEV (1814 entries), FIRST EPSS (1814 scores)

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
| CVE-2026-109618 | PHP Group PHP | yes | 1.000 (100th pct) | - | [DF-0009](../detections/web/php-request-startup-oom) |
| CVE-2026-109619 | PHP Group PHP | yes | 1.000 (100th pct) | - | [DF-0008](../detections/web/php-multipart-worker-exhaustion) |
| CVE-2026-123158 | OpenBSD OpenSSH | yes | 0.896 (100th pct) | - | [DF-0011](../detections/linux/ssh-password-login-passwordless-account) |
| CVE-2026-132165 | Drupal Core | yes | 0.150 (97th pct) | - | [DF-0014](../detections/web/drupal-installer-reinstall-attempt) |

## Added to KEV in the last 120 days

| Priority | CVE | Product | Added | EPSS | Context | Status | Detections |
|---:|---|---|---|---|---|---|---|
| 75 | CVE-2026-120705 | OSGeo GeoServer | 2026-11-27 | 0.402 (99th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 75 | CVE-2026-123158 | OpenBSD OpenSSH | 2026-11-09 | 0.896 (100th pct) | - | covered | [DF-0011](../detections/linux/ssh-password-login-passwordless-account) |
| 75 | CVE-2026-129243 | OSGeo GeoServer | 2026-11-27 | 0.385 (99th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 75 | CVE-2026-129448 | Apache Roller | 2026-11-20 | 0.518 (99th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 75 | CVE-2026-61500 | Rejetto HTTP File Server (HFS) | 2026-11-30 | 0.553 (99th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 74 | CVE-2026-124194 | Microsoft Office | 2026-11-10 | 0.249 (98th pct) | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 74 | CVE-2026-132165 | Drupal Core | 2026-11-24 | 0.150 (97th pct) | - | covered | [DF-0014](../detections/web/drupal-installer-reinstall-attempt) |
| 74 | CVE-2026-133323 | Mitel MiCollab | 2026-11-25 | 0.124 (96th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 73 | CVE-2026-136716 | Drupal Core | 2026-11-27 | 0.056 (93th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2021-3199 | ONLYOFFICE Docs | 2026-10-08 | 0.887 (100th pct) | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 70 | CVE-2026-109618 | PHP Group PHP | 2026-10-26 | 1.000 (100th pct) | - | covered | [DF-0009](../detections/web/php-request-startup-oom) |
| 70 | CVE-2026-109619 | PHP Group PHP | 2026-10-26 | 1.000 (100th pct) | - | covered | [DF-0008](../detections/web/php-multipart-worker-exhaustion) |
| 70 | CVE-2026-119977 | WordPress WordPress Core | 2026-11-03 | 0.571 (99th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2026-48356 | Adobe Commerce and Magento | 2026-10-27 | 0.762 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2026-71362 | Adobe Commerce and Magento | 2026-09-24 | 0.917 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2026-75650 | Adobe Commerce and Magento | 2026-09-08 | 0.996 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2026-85706 | GitLab Community Edition and Enterprise Edition | 2026-09-11 | 0.974 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2026-87902 | WordPress Core | 2026-09-25 | 0.958 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 70 | CVE-2026-97229 | GitLab Community Edition and Enterprise Edition | 2026-10-29 | 0.764 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 69 | CVE-2026-133303 | Mitel MiCollab | 2026-11-25 | 0.016 (76th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 69 | CVE-2026-46300 | Linux Kernel | 2026-10-28 | 0.236 (98th pct) | - | gap | - |
| 69 | CVE-2026-65660 | Microsoft SharePoint | 2026-09-25 | 0.099 (96th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 69 | CVE-2026-81963 | Microsoft Windows | 2026-09-08 | 0.097 (96th pct) | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 69 | CVE-2026-96951 | Microsoft Windows | 2026-10-13 | 0.131 (96th pct) | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 68 | CVE-2026-85880 | Microsoft Windows | 2026-09-08 | 0.054 (93th pct) | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 67 | CVE-2025-39682 | Linux Kernel | 2026-09-18 | 0.032 (89th pct) | - | gap | - |
| 67 | CVE-2026-133311 | Mitel MiCollab | 2026-11-25 | 0.011 (68th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 66 | CVE-2026-133324 | Mitel MiCollab | 2026-11-25 | 0.010 (63th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 65 | CVE-2026-125160 | TYPO3 TYPO3 CMS | 2026-11-30 | 0.009 (62th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 65 | CVE-2026-133275 | Mitel MiCollab | 2026-11-25 | 0.009 (61th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 65 | CVE-2026-55040 | Microsoft SharePoint | 2026-08-18 | 0.695 (99th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 65 | CVE-2026-73570 | Synacor Zimbra Collaboration Suite (ZCS) | 2026-08-21 | 0.766 (100th pct) | - | generic | [DF-0010](../detections/linux/web-server-spawns-shell) |
| 64 | CVE-2022-0995 | Linux Kernel | 2026-08-26 | 0.089 (95th pct) | - | gap | - |
| 64 | CVE-2025-39964 | Linux Kernel | 2026-09-18 | 0.016 (77th pct) | - | gap | - |
| 63 | CVE-2026-68820 | Microsoft Windows Ancillary Function Driver for WinSock | 2026-08-11 | 0.063 (94th pct) | - | generic | [DF-0006](../detections/windows/script-host-powershell-download-execute), [DF-0012](../detections/windows/lsass-memory-access), [DF-0013](../detections/windows/schtasks-user-writable-path) |
| 61 | CVE-2026-53266 | Linux Kernel | 2026-09-18 | 0.009 (62th pct) | - | gap | - |
| 58 | CVE-2026-53362 | Linux Kernel | 2026-08-27 | 0.013 (72th pct) | - | gap | - |

## Top open gaps (all time)

| Priority | CVE | Product | Added | EPSS | Context |
|---:|---|---|---|---|---|
| 80 | CVE-2021-4034 | Red Hat Polkit | 2022-06-27 | 0.949 (100th pct) | ransomware |
| 80 | CVE-2024-1086 | Linux Kernel | 2024-05-30 | 0.285 (98th pct) | ransomware |
| 79 | CVE-2017-1000253 | Linux Kernel | 2024-09-09 | 0.107 (96th pct) | ransomware |
| 69 | CVE-2026-46300 | Linux Kernel | 2026-10-28 | 0.236 (98th pct) | - |
| 67 | CVE-2025-39682 | Linux Kernel | 2026-09-18 | 0.032 (89th pct) | - |
| 65 | CVE-2013-2094 | Linux Kernel | 2022-09-15 | 0.477 (99th pct) | - |
| 65 | CVE-2013-6282 | Linux Kernel | 2022-09-15 | 0.397 (99th pct) | - |
| 65 | CVE-2014-3153 | Linux Kernel | 2022-05-25 | 0.340 (98th pct) | - |
| 65 | CVE-2016-5195 | Linux Kernel | 2022-03-03 | 0.835 (100th pct) | - |
| 65 | CVE-2019-13272 | Linux Kernel | 2021-12-10 | 0.522 (99th pct) | - |
| 65 | CVE-2021-22555 | Linux Kernel | 2025-10-06 | 0.787 (100th pct) | - |
| 65 | CVE-2021-3156 | Sudo Sudo | 2022-04-06 | 1.000 (100th pct) | - |
| 65 | CVE-2021-3493 | Linux Kernel | 2022-10-20 | 0.492 (99th pct) | - |
| 65 | CVE-2022-0847 | Linux Kernel | 2022-04-25 | 0.928 (100th pct) | - |
| 65 | CVE-2025-32463 | Sudo Sudo | 2025-09-29 | 0.538 (99th pct) | - |
| 65 | CVE-2026-31431 | Linux Kernel | 2026-05-01 | 1.000 (100th pct) | - |
| 64 | CVE-2010-3904 | Linux Kernel | 2023-05-12 | 0.159 (97th pct) | - |
| 64 | CVE-2014-0196 | Linux Kernel | 2023-05-12 | 0.205 (98th pct) | - |
| 64 | CVE-2018-14634 | Linux Kernel | 2026-01-26 | 0.150 (97th pct) | - |
| 64 | CVE-2021-22600 | Linux Kernel | 2022-04-11 | 0.066 (94th pct) | - |
| 64 | CVE-2021-3560 | Red Hat Polkit | 2023-05-12 | 0.218 (98th pct) | - |
| 64 | CVE-2022-0185 | Linux Kernel | 2024-08-21 | 0.252 (98th pct) | - |
| 64 | CVE-2022-0995 | Linux Kernel | 2026-08-26 | 0.089 (95th pct) | - |
| 64 | CVE-2022-2586 | Linux Kernel | 2024-06-26 | 0.102 (96th pct) | - |
| 64 | CVE-2023-0386 | Linux Kernel | 2025-06-17 | 0.079 (95th pct) | - |

Priority = 40 for KEV, +15 known ransomware use, +25 x EPSS percentile, +10 if added in the last 30 days (+5 within 90), +5 MISP sighting, +5 if MISP names an actor or malware.
