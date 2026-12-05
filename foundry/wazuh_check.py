"""Static checks, bundling and logtest replay for Wazuh rules.

Test case format (``tests/wazuh.yml``):

    cases:
      - name: what this case shows
        log_format: json | syslog          # json for Windows EventChannel events
        location: EventChannel | /var/log/auth.log
        event: <mapping or raw line>       # or events: [...] / repeat: N for frequency rules
        expect: 100010                     # this rule must fire; null = none of this detection's rules
        expect_not: 100081                 # optional: this rule must not fire

Rule ID convention: detection DF-00NN owns Wazuh rule IDs 1000N0..1000N9
(e.g. DF-0007 -> 100070-100079), inside Wazuh's custom range 100000-120000.

CDB lists used by a rule live in ``<detection>/wazuh_lists/<list-name>`` and are
installed to ``/var/ossec/etc/lists/detectionfoundry/<list-name>``.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

from .catalog import REPO_ROOT, Detection

WAZUH_IMAGE = "wazuh/wazuh-manager:4.14.1"
HERE = Path(__file__).resolve().parent / "wazuh"
LIST_DIR = "etc/lists/detectionfoundry"


def _rules_xml(detection: Detection) -> str:
    text = detection.wazuh_file.read_text(encoding="utf-8")
    return re.sub(r"<\?xml[^>]*\?>", "", text).strip()


def parse_rules(detection: Detection) -> list[ET.Element]:
    root = ET.fromstring(f"<root>{_rules_xml(detection)}</root>")
    return root.findall(".//rule")


def static_check(detection: Detection) -> list[str]:
    errors = []
    try:
        rules = parse_rules(detection)
    except ET.ParseError as exc:
        return [f"wazuh.xml is not valid XML: {exc}"]
    if not rules:
        errors.append("wazuh.xml contains no <rule>")
    attack = set(detection.meta["attack"])
    for rule in rules:
        rid = int(rule.get("id", "0"))
        if rid not in detection.wazuh_id_range:
            errors.append(f"rule {rid} is outside this detection's range {detection.wazuh_id_range.start}-{detection.wazuh_id_range.stop - 1}")
        if rule.get("level") is None:
            errors.append(f"rule {rid} has no level")
        if rule.find("description") is None:
            errors.append(f"rule {rid} has no description")
        mitre = {e.text.strip() for e in rule.findall("./mitre/id")}
        if not mitre:
            errors.append(f"rule {rid} has no <mitre> technique")
        if mitre - attack:
            errors.append(f"rule {rid} maps {sorted(mitre - attack)}, not listed in detection.yml attack")
        for lst in rule.findall("list"):
            name = (lst.text or "").strip()
            if not name.startswith(LIST_DIR + "/"):
                errors.append(f"rule {rid} list '{name}' must live under {LIST_DIR}/")
            elif not (detection.path / "wazuh_lists" / name.split("/")[-1]).exists():
                errors.append(f"rule {rid} uses list '{name}' but wazuh_lists/{name.split('/')[-1]} is missing")
    return errors


def bundle(detections: list[Detection], out_dir: Path) -> Path:
    """Write one rules file (+ lists) ready to drop into /var/ossec/etc."""
    out_dir.mkdir(parents=True, exist_ok=True)
    parts = []
    for d in detections:
        if d.wazuh_file:
            parts.append(f"<!-- {d.id} {d.meta['title']} ({d.rel}) -->\n{_rules_xml(d)}")
            lists = d.path / "wazuh_lists"
            if lists.is_dir():
                (out_dir / "lists").mkdir(exist_ok=True)
                for lst in lists.iterdir():
                    shutil.copy(lst, out_dir / "lists" / lst.name)
    rules_file = out_dir / "detectionfoundry_rules.xml"
    rules_file.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    return rules_file


def load_cases(detection: Detection) -> list[dict[str, Any]]:
    spec_file = detection.tests_dir / "wazuh.yml"
    if not spec_file.exists():
        return []
    cases = []
    for i, case in enumerate(yaml.safe_load(spec_file.read_text(encoding="utf-8"))["cases"]):
        events = case.get("events") or [case["event"]] * int(case.get("repeat", 1))
        events = [e if isinstance(e, str) else json.dumps(e) for e in events]
        cases.append({
            "key": f"{detection.id}#{i}",
            "name": case["name"],
            "detection": detection,
            "log_format": case.get("log_format", "syslog"),
            "location": case.get("location", "/var/log/syslog"),
            "events": events,
            "session": f"{detection.id}#{i}" if len(events) > 1 else None,
            "expect": case.get("expect"),
            "expect_not": case.get("expect_not"),
        })
    return cases


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def replay(detections: list[Detection], image: str = WAZUH_IMAGE) -> list[dict[str, Any]]:
    """Start a throwaway Wazuh manager, load the rules and replay every test case."""
    cases = [c for d in detections if d.wazuh_file for c in load_cases(d)]
    if not cases:
        return []
    name = f"df-wazuh-{uuid.uuid4().hex[:8]}"
    _docker("run", "-d", "--rm", "--name", name, image)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rules = bundle(detections, tmp_path)
            _wait(name, lambda: _docker("exec", name, "test", "-S", "/var/ossec/queue/sockets/logtest", check=False).returncode == 0)
            _docker("cp", str(rules), f"{name}:/var/ossec/etc/rules/zz_detectionfoundry.xml")
            # The shims sit right after the built-in Sysmon parents (0595) and before the built-in
            # Sysmon detections (0800+), so built-in rules compete with ours exactly as in production.
            _docker("cp", str(HERE / "test_shims.xml"), f"{name}:/var/ossec/ruleset/rules/0596-detectionfoundry-test-shims.xml")
            if (tmp_path / "lists").exists():
                _docker("exec", name, "mkdir", "-p", f"/var/ossec/{LIST_DIR}")
                conf = tmp_path / "ossec.conf"
                _docker("cp", f"{name}:/var/ossec/etc/ossec.conf", str(conf))
                entries = ""
                for lst in sorted((tmp_path / "lists").iterdir()):
                    _docker("cp", str(lst), f"{name}:/var/ossec/{LIST_DIR}/{lst.name}")
                    entries += f"    <list>{LIST_DIR}/{lst.name}</list>\n"
                text = conf.read_text(encoding="utf-8")
                conf.write_text(text.replace("  </ruleset>", entries + "  </ruleset>", 1), encoding="utf-8")
                _docker("cp", str(conf), f"{name}:/var/ossec/etc/ossec.conf")
                _docker("exec", name, "chown", "root:wazuh", "/var/ossec/etc/ossec.conf")
                _docker("exec", name, "chmod", "660", "/var/ossec/etc/ossec.conf")
            _docker("exec", name, "chown", "-R", "wazuh:wazuh", "/var/ossec/etc/rules", "/var/ossec/etc/lists", "/var/ossec/ruleset/rules")
            _docker("cp", str(HERE / "logtest_client.py"), f"{name}:/tmp/logtest_client.py")
            payload = [{k: v for k, v in c.items() if k != "detection"} for c in cases]
            (tmp_path / "cases.json").write_text(json.dumps(payload), encoding="utf-8")
            _docker("cp", str(tmp_path / "cases.json"), f"{name}:/tmp/cases.json")
            _docker("exec", name, "/var/ossec/bin/wazuh-control", "restart", check=False)
            probe = [{"key": "probe", "events": ["probe"], "log_format": "syslog", "location": "probe"}]
            (tmp_path / "probe.json").write_text(json.dumps(probe), encoding="utf-8")
            _docker("cp", str(tmp_path / "probe.json"), f"{name}:/tmp/probe.json")
            python = "/var/ossec/framework/python/bin/python3"
            _wait(name, lambda: _docker("exec", name, python, "/tmp/logtest_client.py", "/tmp/probe.json", check=False).returncode == 0)
            out = _docker("exec", name, python, "/tmp/logtest_client.py", "/tmp/cases.json").stdout
    finally:
        _docker("rm", "-f", name, check=False)

    by_key = {r["key"]: r for r in json.loads(out)}
    results = []
    for case in cases:
        fired = [int(x) for x in by_key[case["key"]]["fired"] if x]
        det: Detection = case["detection"]
        own = [f for f in fired if f in det.wazuh_id_range]
        last = fired[-1] if fired else None
        if case["expect_not"] is not None:
            ok = int(case["expect_not"]) not in fired
        elif case["expect"] is None:
            ok = not own
        else:
            ok = int(case["expect"]) in fired
        warnings = [m for m in by_key[case["key"]]["messages"] if "WARNING" in m or "ERROR" in m]
        expect = f"not {case['expect_not']}" if case["expect_not"] is not None else case["expect"]
        results.append({"detection": det.id, "name": case["name"], "ok": ok, "expect": expect,
                        "last_rule": last, "warnings": warnings})
    return results


def _wait(name: str, ready, timeout: int = 240) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if ready():
            return
        time.sleep(3)
    logs = _docker("logs", "--tail", "50", name, check=False).stdout
    raise TimeoutError(f"Wazuh container {name} not ready after {timeout}s\n{logs}")
