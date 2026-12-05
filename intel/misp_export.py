"""Export the detection library as MISP events.

Every detection becomes one MISP event that carries its rules as attributes:

    sigma.yml      -> attribute type "sigma"          (category Payload installation)
    yara.yar       -> attribute type "yara"           (category Payload installation)
    cves           -> attribute type "vulnerability"  (category External analysis)
    references     -> attribute type "link"           (category External analysis)

Tags: TLP, ATT&CK techniques as the MISP mitre-attack-pattern galaxy, plus the galaxy tags in
``detection.yml`` intel.misp_galaxy (threat actors, malware). Event UUIDs are derived from the
detection ID, so re-exporting updates the same events instead of creating duplicates.

The output directory is a valid MISP feed (manifest.json + <uuid>.json + hashes.csv): a MISP
instance can subscribe to it (Sync Actions > Feeds > Add feed, format "MISP Feed"), for example
from the raw GitHub URL of a release branch.

    python -m intel.misp_export                 # writes build/misp/
    python -m intel.misp_export --push          # also add/update events on MISP_URL with MISP_KEY
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from foundry import attack
from foundry.catalog import REPO_ROOT, Detection, load_config, load_detections

OUT_DIR = REPO_ROOT / "build" / "misp"
NAMESPACE = uuid.UUID("6f2b1c1e-5d1a-4c7e-9a43-0d7e1f0c2a91")  # DetectionFoundry, fixed forever
ORG = {"name": "DetectionFoundry", "uuid": str(uuid.uuid5(NAMESPACE, "org"))}
THREAT_LEVEL = {"critical": "1", "high": "1", "medium": "2", "low": "3", "informational": "4"}
TLP = "tlp:clear"


def _timestamp(day: str) -> str:
    return str(int(datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()))


def _attr(event_uuid: str, type_: str, category: str, value: str, comment: str, ts: str, ids: bool = False) -> dict[str, Any]:
    return {
        "uuid": str(uuid.uuid5(uuid.UUID(event_uuid), f"{type_}:{value}")),
        "type": type_, "category": category, "value": value, "comment": comment,
        "to_ids": ids, "distribution": "5", "timestamp": ts,
    }


def event_for(detection: Detection) -> dict[str, Any]:
    meta = detection.meta
    event_uuid = str(uuid.uuid5(NAMESPACE, detection.id))
    day = str(meta.get("modified") or meta["created"])
    ts = _timestamp(day)
    repo_url = load_config().get("repository_url", "").rstrip("/")
    tags = [TLP, f'detectionfoundry:id="{detection.id}"', f'detectionfoundry:platform="{meta["platform"]}"']
    for tid in meta["attack"]:
        tag = attack.misp_galaxy_tag(tid)
        if tag:
            tags.append(tag)
    tags += (meta.get("intel") or {}).get("misp_galaxy", []) or []

    attributes = []
    if detection.sigma_text:
        attributes.append(_attr(event_uuid, "sigma", "Payload installation", detection.sigma_text,
                                f"{detection.id} Sigma rule", ts, ids=meta["status"] in ("test", "stable")))
    if detection.yara_file:
        attributes.append(_attr(event_uuid, "yara", "Payload installation", detection.yara_file.read_text(encoding="utf-8"),
                                f"{detection.id} YARA rule", ts, ids=meta["status"] in ("test", "stable")))
    for cve in meta.get("cves", []) or []:
        attributes.append(_attr(event_uuid, "vulnerability", "External analysis", cve, "Targeted by this detection", ts))
    for ref in meta.get("references", []) or []:
        attributes.append(_attr(event_uuid, "link", "External analysis", ref, "Reference", ts))
    if meta.get("article"):
        attributes.append(_attr(event_uuid, "link", "External analysis", meta["article"], "Write-up", ts))
    if repo_url:
        attributes.append(_attr(event_uuid, "link", "External analysis", f"{repo_url}/tree/main/{detection.rel}",
                                "Detection package (all formats, tests, triage playbook)", ts))

    return {"Event": {
        "uuid": event_uuid,
        "info": f"DetectionFoundry {detection.id}: {meta['title']}",
        "date": day,
        "timestamp": ts,
        "publish_timestamp": ts,
        "published": True,
        "analysis": "2" if meta["status"] in ("test", "stable") else "1",
        "threat_level_id": THREAT_LEVEL.get(meta["severity"], "2"),
        "distribution": "3",
        "Orgc": ORG,
        "Tag": [{"name": t} for t in tags],
        "Attribute": attributes,
    }}


def write_feed(events: list[dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest, hashes = {}, []
    for wrapper in events:
        ev = wrapper["Event"]
        (out_dir / f"{ev['uuid']}.json").write_text(json.dumps(wrapper, indent=2) + "\n", encoding="utf-8")
        manifest[ev["uuid"]] = {k: ev[k] for k in ("info", "date", "timestamp", "publish_timestamp",
                                                    "analysis", "threat_level_id", "Orgc", "Tag")}
        hashes += [f"{hashlib.md5(a['value'].encode()).hexdigest()},{ev['uuid']}" for a in ev["Attribute"]]
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "hashes.csv").write_text("\n".join(hashes) + "\n", encoding="utf-8")


def push(events: list[dict[str, Any]]) -> None:
    url, key = os.environ.get("MISP_URL"), os.environ.get("MISP_KEY")
    if not (url and key):
        raise SystemExit("--push needs MISP_URL and MISP_KEY")
    from pymisp import MISPEvent, PyMISP  # optional dependency: pip install pymisp

    misp = PyMISP(url, key, ssl=os.environ.get("MISP_VERIFY_TLS", "true").lower() != "false")
    for wrapper in events:
        event = MISPEvent()
        event.from_dict(**wrapper)
        exists = misp.event_exists(event.uuid)
        result = misp.update_event(event, event.uuid) if exists else misp.add_event(event)
        state = "error" if isinstance(result, dict) and result.get("errors") else ("updated" if exists else "added")
        print(f"{state:8} {event.info}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m intel.misp_export", description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, default=OUT_DIR)
    parser.add_argument("--only", nargs="*", help="detection IDs to export")
    parser.add_argument("--push", action="store_true", help="add/update the events on a MISP instance")
    args = parser.parse_args(argv)

    detections = [d for d in load_detections() if not args.only or d.id in args.only]
    events = [event_for(d) for d in detections]
    write_feed(events, args.out)
    print(f"wrote {len(events)} MISP events to {args.out}")
    if args.push:
        push(events)
    return 0


if __name__ == "__main__":
    sys.exit(main())
