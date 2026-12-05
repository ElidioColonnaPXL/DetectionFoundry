"""Discover and load detection packages.

A detection package is a folder under ``detections/`` that holds a ``detection.yml``.
Everything else in the folder is optional and discovered by file name:

    detection.yml      metadata (required)
    sigma.yml          Sigma rule, the source of truth for SIEM queries
    yara.yar           YARA rule
    wazuh.xml          Wazuh rule(s)
    queries/           generated or hand-written SIEM queries
    tests/             test events and fixtures
    README.md          write-up and triage playbook
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "detections"
CONFIG_FILE = REPO_ROOT / "foundry.yml"


class _StringDateLoader(yaml.SafeLoader):
    """SafeLoader that keeps dates as ISO strings, so metadata round-trips cleanly."""


_StringDateLoader.yaml_implicit_resolvers = {
    key: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.load(handle, Loader=_StringDateLoader)


def load_config() -> dict[str, Any]:
    return load_yaml(CONFIG_FILE)


@dataclass
class Detection:
    path: Path
    meta: dict[str, Any] = field(repr=False)

    @property
    def id(self) -> str:
        return self.meta["id"]

    @property
    def slug(self) -> str:
        return self.path.name

    @property
    def number(self) -> int:
        """DF-0007 -> 7. Used to derive the Wazuh rule ID range."""
        return int(self.id.split("-")[1])

    @property
    def wazuh_id_range(self) -> range:
        """Each detection owns ten Wazuh rule IDs: DF-0007 -> 100070..100079."""
        start = 100000 + self.number * 10
        return range(start, start + 10)

    @property
    def rel(self) -> str:
        return self.path.relative_to(REPO_ROOT).as_posix()

    def file(self, name: str) -> Path | None:
        candidate = self.path / name
        return candidate if candidate.exists() else None

    @property
    def sigma_file(self) -> Path | None:
        return self.file("sigma.yml")

    @property
    def yara_file(self) -> Path | None:
        return self.file("yara.yar")

    @property
    def wazuh_file(self) -> Path | None:
        return self.file("wazuh.xml")

    @property
    def readme(self) -> Path | None:
        return self.file("README.md")

    @property
    def tests_dir(self) -> Path:
        return self.path / "tests"

    @cached_property
    def sigma_text(self) -> str | None:
        return self.sigma_file.read_text(encoding="utf-8") if self.sigma_file else None

    @property
    def formats(self) -> list[str]:
        """Human-readable list of implementations present in the package."""
        out = []
        if self.sigma_file:
            out.append("Sigma")
        config = load_config()
        for name, target in config["targets"].items():
            if (self.path / target["output"]).exists():
                out.append(target["short"])
        if self.wazuh_file:
            out.append("Wazuh")
        if self.yara_file:
            out.append("YARA")
        return out


def load_detections(root: Path = DETECTIONS_DIR) -> list[Detection]:
    detections = []
    for meta_file in sorted(root.glob("**/detection.yml")):
        detections.append(Detection(path=meta_file.parent, meta=load_yaml(meta_file)))
    return sorted(detections, key=lambda d: d.id)
