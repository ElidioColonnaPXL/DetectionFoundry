"""Library-level checks: metadata, ATT&CK IDs, generated files up to date."""

from foundry import convert, coverage
from foundry.catalog import load_detections
from foundry.validate import validate
from foundry.yara_check import minimal_pe

DETECTIONS = load_detections()


def test_library_validates():
    report = validate(DETECTIONS)
    assert not report, "\n".join(f"{k}: {v}" for k, v in report.items())


def test_generated_queries_are_current():
    bad = [r for r in convert.run(DETECTIONS, check=True) if r.status in ("stale", "error", "missing-manual")]
    assert not bad, "\n".join(f"{r.detection.id} {r.target} {r.status} {r.detail}" for r in bad)


def test_coverage_is_current():
    assert not coverage.run(DETECTIONS, check=True), "run `python -m foundry coverage`"


def test_minimal_pe_is_parsed_as_pe():
    import yara_x

    compiler = yara_x.Compiler()
    compiler.add_source('import "pe" rule is_pe { condition: pe.is_pe }')
    assert compiler.build().scan(minimal_pe(b"hello")).matching_rules
