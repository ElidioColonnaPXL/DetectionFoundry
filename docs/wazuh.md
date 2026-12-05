# Wazuh rules

## Deploying

```bash
python -m foundry wazuh-bundle build/wazuh
```

gives `build/wazuh/detectionfoundry_rules.xml` and `build/wazuh/lists/`. On the manager:

```bash
cp detectionfoundry_rules.xml /var/ossec/etc/rules/
mkdir -p /var/ossec/etc/lists/detectionfoundry && cp lists/* /var/ossec/etc/lists/detectionfoundry/
chown -R wazuh:wazuh /var/ossec/etc/rules /var/ossec/etc/lists/detectionfoundry
```

Register each list in `ossec.conf` inside `<ruleset>`:

```xml
<list>etc/lists/detectionfoundry/passwordless-accounts</list>
```

then `systemctl restart wazuh-manager`. Windows rules need Sysmon with a config that logs the
relevant event IDs (1, 7, 10, 22) and the Security channel for 4769.

## Patterns that work

Wazuh evaluates child rules of the first parent that matches, and stops at the first sibling that
matches. A rule that is correct on its own can therefore never fire because a built-in rule took
the event first. The replay tests catch this; these are the fixes used in the library:

- **Several parents**: `<if_sid>31100, 31108, 31530</if_sid>` for web access logs, because 2xx
  lines go to 31108 and POSTs to 31530 before your rule is considered.
- **Built-in detection already matches**: add a second rule under the built-in's group, e.g.
  DF-0012 has 100120 under `sysmon_event_10` and 100121 under `sysmon_eid10_detections`.
- **Escaping**: eventchannel values contain doubled backslashes (`C:\\Users\\...`) and quotes as
  `\"`. Write `\\+` for a path separator and `\\?["']` for a quote.
- **CDB lists** for per-environment data (DF-0011 reads accounts without passwords). Lists live in
  `wazuh_lists/` of the detection and are installed by the bundle and by the test harness.

## Test cases

`tests/wazuh.yml`:

```yaml
cases:
  - name: what this event is
    location: /var/log/auth.log      # text logs: raw line in `event`
    event: 'Dec  5 10:00:00 host sshd[1]: ...'
    expect: 100110                   # must be among the rules that fired
  - name: benign lookalike
    event: ...
    expect: null                     # none of this detection's rules may fire
  - name: built-in must not win
    events: [..., ...]               # several events in one logtest session (or repeat: N)
    expect_not: 92900
```

Windows events use `log_format: json`, `location: EventChannel` and the `win.system` /
`win.eventdata` structure. See [testing.md](testing.md) for how they are replayed.
