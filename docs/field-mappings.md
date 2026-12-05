# Field mappings

Sigma rules use generic field names. Each target backend uses a pipeline per `platform`
(configured in `foundry.yml`, overridable per detection).

| Platform | Splunk (SPL) | Sentinel / Defender XDR (KQL) | Elastic (Lucene) |
| --- | --- | --- | --- |
| windows | `sysmon` + `splunk_windows` (Sysmon via Splunk Add-on for Sysmon) | `microsoft_xdr` (DeviceProcessEvents, DeviceImageLoadEvents...) | `ecs_windows` (Winlogbeat / Elastic Agent) |
| linux | `pipelines/splunk_linux.yml` | `sentinel_asim` | `pipelines/ecs_linux.yml` |
| web | `pipelines/splunk_web.yml` | `sentinel_asim` | `pipelines/ecs_web.yml` |

## Linux (custom pipelines)

| Sigma | Splunk | Elastic (ECS) |
| --- | --- | --- |
| process_creation | `sourcetype=sysmon:linux` | `event.category:process AND event.type:start` |
| `Image`, `CommandLine`, `ParentImage`, `User` | Sysmon for Linux names | `process.executable`, `process.command_line`, `process.parent.executable`, `user.name` |
| sshd (service) | `sourcetype=linux_secure`, message → `_raw` | `event.dataset:system.auth`, user → `user.name` |

## Web (custom pipelines)

| Sigma (webserver) | Splunk `access_combined` | Elastic (ECS) |
| --- | --- | --- |
| `c-ip` | `clientip` | `source.ip` |
| `cs-method` | `method` | `http.request.method` |
| `c-uri` | `uri` | `url.original` |
| `sc-status` | `status` | `http.response.status_code` |
| `sc-bytes` | `bytes` | `http.response.body.bytes` |
| `cs-user-agent` | `useragent` | `user_agent.original` |
| Apache error log (`product: apache`, `service: error`) | `sourcetype=apache:error`, message → `_raw` | `event.dataset:apache.error` |

## Where the backends fall short

These detections ship a hand-written query for one target, with the reason in `detection.yml`:

| Detection | Target | Why |
| --- | --- | --- |
| DF-0003 | Sentinel | No `dns_query` mapping in the Defender XDR pipeline; DNS is in `DeviceEvents` |
| DF-0007 | Sentinel | 4769 fields live in `SecurityEvent.EventData` XML |
| DF-0008 | Sentinel, Elastic | Correlation rule (count per client IP); Elastic version uses ES\|QL |
| DF-0009 | Sentinel | Apache error log has no standard table; uses `ApacheError_CL` |
| DF-0011 | Sentinel | sshd lines are unparsed in `Syslog` |
| DF-0012 | Sentinel | process_access is `DeviceEvents` `OpenProcessApiCall` |

Adjust index and sourcetype names in the Splunk pipelines to your environment (HTB labs often use
`index=main`); the generated SPL then follows.
