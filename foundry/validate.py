"""Library-wide consistency checks.

Each check returns human-readable problems; an empty list means the library is valid.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import jsonschema
import yaml

from . import attack
from .catalog import Detection
from .wazuh_check import static_check as wazuh_static_check

SCHEMA = json.loads((Path(__file__).parent / "schema" / "detection.schema.json").read_text(encoding="utf-8"))

README_SECTIONS = [
    "## Why this detection exists",
    "## Detection logic",
    "## Triage playbook",
    "## False positives and tuning",
    "## Blind spots and evasion",
    "## Validation",
    "## References",
]


def check_schema(d: Detection) -> list[str]:
    validator = jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker())
    return [f"detection.yml: {'/'.join(map(str, e.path)) or '(root)'}: {e.message}" for e in validator.iter_errors(d.meta)]


def check_files(d: Detection) -> list[str]:
    errors = []
    if not (d.sigma_file or d.yara_file):
        errors.append("needs at least sigma.yml or yara.yar")
    if not d.readme:
        errors.append("README.md is missing")
    else:
        text = d.readme.read_text(encoding="utf-8")
        if not text.startswith(f"# {d.id}"):
            errors.append(f"README.md must start with '# {d.id}'")
        for section in README_SECTIONS:
            if section not in text:
                errors.append(f"README.md is missing section '{section}'")
    if d.sigma_file:
        for name in ("sigma_positive.json", "sigma_negative.json"):
            if not (d.tests_dir / name).exists():
                errors.append(f"tests/{name} is missing")
    if d.yara_file and not (d.tests_dir / "yara.yml").exists():
        errors.append("tests/yara.yml is missing")
    if d.wazuh_file and not (d.tests_dir / "wazuh.yml").exists():
        errors.append("tests/wazuh.yml is missing")
    if d.meta.get("platform") == "file" and d.sigma_file:
        errors.append("platform 'file' is for YARA-only detections")
    return errors


def check_attack(d: Detection) -> list[str]:
    errors = []
    for tid in d.meta.get("attack", []):
        tech = attack.lookup(tid)
        if tech is None:
            errors.append(f"{tid} does not exist in MITRE ATT&CK Enterprise")
        elif tech.deprecated:
            errors.append(f"{tid} is deprecated or revoked in MITRE ATT&CK")
    return errors


def check_sigma_consistency(d: Detection) -> list[str]:
    """Sigma tags must agree with detection.yml so the coverage map tells the truth."""
    if not d.sigma_file:
        return []
    errors = []
    docs = [doc for doc in yaml.safe_load_all(d.sigma_text) if doc]
    detection_rules = [doc for doc in docs if "detection" in doc]
    tags = {t.lower() for doc in docs for t in doc.get("tags", [])}
    sigma_techniques = {t.split(".", 1)[1].upper() for t in tags if t.startswith("attack.t")}
    meta_techniques = set(d.meta.get("attack", []))
    if sigma_techniques != meta_techniques:
        errors.append(f"Sigma ATT&CK tags {sorted(sigma_techniques)} differ from detection.yml {sorted(meta_techniques)}")
    sigma_cves = {"CVE-" + t.split(".", 1)[1].upper() for t in tags if t.startswith("cve.")}
    if sigma_cves != set(d.meta.get("cves", [])):
        errors.append(f"Sigma CVE tags {sorted(sigma_cves)} differ from detection.yml {sorted(d.meta.get('cves', []))}")
    for doc in detection_rules:
        if doc.get("status") != d.meta["status"]:
            errors.append(f"Sigma status '{doc.get('status')}' differs from detection.yml '{d.meta['status']}'")
    return errors


def check_library(detections: list[Detection]) -> list[str]:
    errors = []
    for key, label in ((lambda d: d.id, "detection id"), (lambda d: d.meta["title"], "title")):
        counts = Counter(key(d) for d in detections)
        errors += [f"duplicate {label}: {v}" for v, n in counts.items() if n > 1]
    sigma_ids = Counter(
        doc["id"] for d in detections if d.sigma_file
        for doc in yaml.safe_load_all(d.sigma_text) if doc and "id" in doc
    )
    errors += [f"duplicate Sigma rule id: {v}" for v, n in sigma_ids.items() if n > 1]
    return errors


def validate(detections: list[Detection]) -> dict[str, list[str]]:
    report: dict[str, list[str]] = {}
    for d in detections:
        problems = check_schema(d)
        if not problems:  # later checks assume a schema-valid file
            problems += check_files(d) + check_attack(d) + check_sigma_consistency(d)
            if d.wazuh_file:
                problems += [f"wazuh.xml: {e}" for e in wazuh_static_check(d)]
        if problems:
            report[d.rel] = problems
    library = check_library(detections)
    if library:
        report["(library)"] = library
    return report
