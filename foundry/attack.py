"""MITRE ATT&CK Enterprise lookups backed by the official STIX bundle.

The bundle is downloaded once and cached under ``.cache/``. Set ``FOUNDRY_ATTACK_STIX``
to a local file path to work offline.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import requests

from .catalog import REPO_ROOT, load_config

# Kill-chain order used by the ATT&CK Navigator and the coverage tables.
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    deprecated: bool
    url: str

    @property
    def display_name(self) -> str:
        return self.name


def _bundle_path() -> Path:
    override = os.environ.get("FOUNDRY_ATTACK_STIX")
    if override:
        return Path(override)
    config = load_config()["attack"]
    cache = REPO_ROOT / config["cache"]
    if not cache.exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        response = requests.get(config["stix_url"], timeout=120)
        response.raise_for_status()
        cache.write_bytes(response.content)
    return cache


@lru_cache(maxsize=1)
def version() -> str:
    """ATT&CK release of the cached bundle, e.g. '18.1'."""
    bundle = json.loads(_bundle_path().read_text(encoding="utf-8"))
    for obj in bundle["objects"]:
        if obj.get("type") == "x-mitre-collection":
            return str(obj.get("x_mitre_version", "unknown"))
    return "unknown"


@lru_cache(maxsize=1)
def techniques() -> dict[str, Technique]:
    bundle = json.loads(_bundle_path().read_text(encoding="utf-8"))
    by_stix_id: dict[str, dict] = {}
    out: dict[str, Technique] = {}
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        refs = [r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if not refs:
            continue
        tid = refs[0]["external_id"]
        by_stix_id[obj["id"]] = obj
        name = obj["name"]
        if obj.get("x_mitre_is_subtechnique"):
            parent_id = tid.split(".")[0]
            # Parent name is resolved in a second pass below.
            name = f"{{{parent_id}}}: {name}"
        out[tid] = Technique(
            id=tid,
            name=name,
            tactics=tuple(p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"),
            deprecated=bool(obj.get("revoked") or obj.get("x_mitre_deprecated")),
            url=refs[0].get("url", f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"),
        )
    # Resolve "{T1003}: LSASS Memory" into "OS Credential Dumping: LSASS Memory".
    for tid, tech in list(out.items()):
        if tech.name.startswith("{"):
            parent_id, sub_name = tech.name[1:].split("}: ", 1)
            parent = out.get(parent_id)
            full = f"{parent.name}: {sub_name}" if parent else sub_name
            out[tid] = Technique(tech.id, full, tech.tactics, tech.deprecated, tech.url)
    return out


def lookup(tid: str) -> Technique | None:
    return techniques().get(tid)


def misp_galaxy_tag(tid: str) -> str | None:
    """Tag name used by the MISP mitre-attack-pattern galaxy, e.g. 'Kerberoasting - T1558.003'."""
    tech = lookup(tid)
    if not tech:
        return None
    short = tech.name.split(": ", 1)[-1]
    return f'misp-galaxy:mitre-attack-pattern="{short} - {tid}"'
