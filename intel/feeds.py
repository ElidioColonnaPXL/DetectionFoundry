"""Clients for the public feeds the library tracks.

All network access is in this module. Every fetcher accepts a local file instead, which is how
the unit tests run offline and how you can work from a saved snapshot.

- CISA KEV        https://github.com/cisagov/kev-data
- FIRST EPSS      https://api.first.org/data/v1/epss
- MISP OSINT feed https://www.circl.lu/doc/misp/feed-osint/  (MISP-format feed, no instance needed)
- MISP instance   via PyMISP when MISP_URL and MISP_KEY are set (optional)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Iterable

import requests

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CIRCL_FEED_URL = "https://www.circl.lu/doc/misp/feed-osint"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
TIMEOUT = 60
USER_AGENT = "DetectionFoundry-intel/1.0 (+https://github.com/ElidioColonnaPXL/DetectionFoundry)"


def _get(url: str, **kwargs) -> requests.Response:
    response = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}, **kwargs)
    response.raise_for_status()
    return response


# --------------------------------------------------------------------------- CISA KEV

@dataclass
class KevEntry:
    cve: str
    vendor: str
    product: str
    name: str
    date_added: str
    description: str
    ransomware: bool
    required_action: str
    due_date: str
    notes: str = ""

    @property
    def vendor_product(self) -> str:
        return f"{self.vendor} {self.product}"


def load_kev(path: Path | None = None) -> list[KevEntry]:
    data = json.loads(path.read_text(encoding="utf-8")) if path else _get(KEV_URL).json()
    entries = []
    for v in data["vulnerabilities"]:
        entries.append(KevEntry(
            cve=v["cveID"].upper(),
            vendor=v.get("vendorProject", ""),
            product=v.get("product", ""),
            name=v.get("vulnerabilityName", ""),
            date_added=v.get("dateAdded", ""),
            description=v.get("shortDescription", ""),
            ransomware=v.get("knownRansomwareCampaignUse", "").lower() == "known",
            required_action=v.get("requiredAction", ""),
            due_date=v.get("dueDate", ""),
            notes=v.get("notes", ""),
        ))
    return entries


# --------------------------------------------------------------------------- FIRST EPSS

@dataclass
class Epss:
    score: float
    percentile: float


def load_epss(cves: Iterable[str], path: Path | None = None, batch: int = 50) -> dict[str, Epss]:
    """EPSS scores for the given CVEs. ``path`` is a saved API response (``{"data": [...]}``)."""
    rows: list[dict[str, Any]] = []
    if path:
        rows = json.loads(path.read_text(encoding="utf-8"))["data"]
    else:
        cves = sorted(set(cves))
        for i in range(0, len(cves), batch):
            rows += _get(EPSS_URL, params={"cve": ",".join(cves[i:i + batch])}).json().get("data", [])
    return {r["cve"].upper(): Epss(float(r["epss"]), float(r["percentile"])) for r in rows}


# --------------------------------------------------------------------------- MISP

@dataclass
class MispContext:
    """What MISP knows about one CVE: the events that mention it and their galaxy tags."""
    events: list[dict[str, str]] = field(default_factory=list)  # {"uuid", "info", "date"}
    threat_actors: set[str] = field(default_factory=set)
    malware: set[str] = field(default_factory=set)
    techniques: set[str] = field(default_factory=set)


def _galaxy_value(tag: str) -> tuple[str, str] | None:
    m = re.match(r'misp-galaxy:([a-z0-9-]+)="(.+)"$', tag)
    return (m.group(1), m.group(2)) if m else None


def parse_misp_event(event: dict[str, Any], into: dict[str, MispContext]) -> None:
    """Fold one MISP-format event ({"Event": {...}}) into the CVE -> context map."""
    ev = event.get("Event", event)
    attributes = list(ev.get("Attribute", []))
    for obj in ev.get("Object", []):
        attributes += obj.get("Attribute", [])
    cves = {a["value"].upper() for a in attributes if a.get("type") == "vulnerability" and CVE_RE.fullmatch(a.get("value", ""))}
    cves |= {c.upper() for c in CVE_RE.findall(ev.get("info", ""))}
    if not cves:
        return
    tags = [t["name"] for t in ev.get("Tag", [])]
    tags += [t["name"] for a in attributes for t in a.get("Tag", [])]
    for cve in cves:
        ctx = into.setdefault(cve, MispContext())
        ctx.events.append({"uuid": ev.get("uuid", ""), "info": ev.get("info", ""), "date": ev.get("date", "")})
        for tag in tags:
            parsed = _galaxy_value(tag)
            if not parsed:
                continue
            galaxy, value = parsed
            if galaxy == "threat-actor":
                ctx.threat_actors.add(value)
            elif galaxy in ("malpedia", "tool", "ransomware", "rat", "botnet"):
                ctx.malware.add(value)
            elif galaxy.startswith("mitre-attack-pattern") or galaxy == "mitre-enterprise-attack-attack-pattern":
                tid = re.search(r"T\d{4}(?:\.\d{3})?", value)
                if tid:
                    ctx.techniques.add(tid.group(0))


def load_misp_feed(feed_url: str = CIRCL_FEED_URL, since_days: int = 30, max_events: int = 300,
                   local_dir: Path | None = None, today: date | None = None) -> dict[str, MispContext]:
    """Read a MISP-format feed (manifest.json + <uuid>.json) and return CVE context.

    ``local_dir`` holds a saved copy of the feed (manifest.json and event files).
    """
    context: dict[str, MispContext] = {}
    if local_dir:
        manifest = json.loads((local_dir / "manifest.json").read_text(encoding="utf-8"))
    else:
        manifest = _get(f"{feed_url}/manifest.json").json()
    cutoff = ((today or date.today()) - timedelta(days=since_days)).isoformat()
    recent = sorted(((meta.get("date", ""), uuid) for uuid, meta in manifest.items() if meta.get("date", "") >= cutoff), reverse=True)
    for _, uuid in recent[:max_events]:
        if local_dir:
            event_file = local_dir / f"{uuid}.json"
            if not event_file.exists():
                continue
            event = json.loads(event_file.read_text(encoding="utf-8"))
        else:
            try:
                event = _get(f"{feed_url}/{uuid}.json").json()
            except requests.RequestException:
                continue
        parse_misp_event(event, context)
    return context


def load_misp_instance(since_days: int = 30) -> dict[str, MispContext]:
    """Query a live MISP instance (MISP_URL, MISP_KEY, optional MISP_VERIFY_TLS=false)."""
    url, key = os.environ.get("MISP_URL"), os.environ.get("MISP_KEY")
    if not (url and key):
        return {}
    from pymisp import PyMISP  # optional dependency: pip install pymisp

    misp = PyMISP(url, key, ssl=os.environ.get("MISP_VERIFY_TLS", "true").lower() != "false")
    events = misp.search(controller="events", type_attribute="vulnerability",
                         publish_timestamp=f"{since_days}d", pythonify=False)
    context: dict[str, MispContext] = {}
    for event in events:
        parse_misp_event(event, context)
    return context
