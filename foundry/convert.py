"""Convert Sigma rules into SIEM queries.

Queries are written next to the rule (``queries/<target>.<ext>``) and committed, so
reviewers can read them on GitHub. ``--check`` mode fails when a committed query no
longer matches its Sigma source.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

from .catalog import REPO_ROOT, Detection, load_config


def _builtin_pipelines() -> dict[str, Callable[..., ProcessingPipeline]]:
    from sigma.pipelines.azuremonitor import azure_monitor_pipeline
    from sigma.pipelines.elasticsearch import ecs_windows
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
    from sigma.pipelines.splunk import splunk_windows_pipeline
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline

    return {
        "sysmon": sysmon_pipeline,
        "splunk_windows": splunk_windows_pipeline,
        "ecs_windows": ecs_windows,
        "microsoft_xdr": microsoft_xdr_pipeline,
        "azure_monitor": azure_monitor_pipeline,
        "sentinel_asim": sentinel_asim_pipeline,
        "windows_audit": windows_audit_pipeline,
        "windows_logsource": windows_logsource_pipeline,
    }


KUSTO_PIPELINES = {"microsoft_xdr", "azure_monitor", "sentinel_asim"}


def _backend(name: str, pipeline: ProcessingPipeline):
    if name == "splunk":
        from sigma.backends.splunk import SplunkBackend
        return SplunkBackend(pipeline)
    if name == "kusto":
        from sigma.backends.kusto import KustoBackend
        return KustoBackend(pipeline)
    if name == "lucene":
        from sigma.backends.elasticsearch import LuceneBackend
        return LuceneBackend(pipeline)
    if name == "sqlite":
        from sigma.backends.sqlite import sqliteBackend
        return sqliteBackend(pipeline)
    raise ValueError(f"Unknown backend '{name}'")


def build_pipeline(names: list[str], table: str | None = None) -> ProcessingPipeline:
    builtins = _builtin_pipelines()
    pipeline = ProcessingPipeline()
    for name in names:
        if name.endswith((".yml", ".yaml")):
            pipeline += ProcessingPipeline.from_yaml((REPO_ROOT / name).read_text(encoding="utf-8"))
        elif name in builtins:
            factory = builtins[name]
            pipeline += factory(query_table=table) if name in KUSTO_PIPELINES and table else factory()
        else:
            raise ValueError(f"Unknown pipeline '{name}'")
    return pipeline


@dataclass
class TargetPlan:
    target: str
    output: Path
    manual: bool
    reason: str | None
    backend: str
    pipelines: list[str]
    table: str | None


def plan(detection: Detection) -> list[TargetPlan]:
    """Resolve which query files a detection should have and how they are produced."""
    if not detection.sigma_file:
        return []
    config = load_config()
    overrides = detection.meta.get("queries", {})
    plans = []
    for target, spec in config["targets"].items():
        override = overrides.get(target, {})
        plans.append(TargetPlan(
            target=target,
            output=detection.path / spec["output"],
            manual=bool(override.get("manual")),
            reason=override.get("reason"),
            backend=spec["backend"],
            pipelines=override.get("pipelines", spec["pipelines"].get(detection.meta["platform"], [])),
            table=override.get("table"),
        ))
    return plans


def convert_target(detection: Detection, p: TargetPlan) -> str:
    collection = SigmaCollection.from_yaml(detection.sigma_text)
    backend = _backend(p.backend, build_pipeline(p.pipelines, p.table))
    queries = backend.convert(collection)
    # A correlation collection yields one query per rule; the last one is the correlation.
    return queries[-1].strip() + "\n"


@dataclass
class ConvertResult:
    detection: Detection
    target: str
    status: str  # written | unchanged | stale | manual | missing-manual | error
    detail: str = ""


def run(detections: list[Detection], check: bool = False) -> list[ConvertResult]:
    results = []
    for detection in detections:
        for p in plan(detection):
            if p.manual:
                exists = p.output.exists() and p.output.read_text(encoding="utf-8").strip()
                results.append(ConvertResult(detection, p.target, "manual" if exists else "missing-manual", p.reason or ""))
                continue
            try:
                query = convert_target(detection, p)
            except Exception as exc:  # surfaced as a failed result, not a crash
                results.append(ConvertResult(detection, p.target, "error", f"{type(exc).__name__}: {exc}"))
                continue
            current = p.output.read_text(encoding="utf-8") if p.output.exists() else None
            if current == query:
                results.append(ConvertResult(detection, p.target, "unchanged"))
            elif check:
                results.append(ConvertResult(detection, p.target, "stale", "run `python -m foundry convert`"))
            else:
                p.output.parent.mkdir(parents=True, exist_ok=True)
                p.output.write_text(query, encoding="utf-8")
                results.append(ConvertResult(detection, p.target, "written"))
    return results
