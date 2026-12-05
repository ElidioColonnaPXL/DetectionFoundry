"""Behaviour tests for every detection in the library.

Sigma: the rule must match every event in tests/sigma_positive.json at least once and
match nothing in tests/sigma_negative.json.
YARA: the rule must compile in YARA-X, match every positive fixture and no negative one.
"""

import pytest
import yaml

from foundry.catalog import load_detections
from foundry.sigma_eval import evaluate, load_events
from foundry.yara_check import build_fixture, compile_rules, matching_rules

DETECTIONS = load_detections()
SIGMA = [d for d in DETECTIONS if d.sigma_file]
YARA = [d for d in DETECTIONS if d.yara_file]


def test_library_is_not_empty():
    assert DETECTIONS, "no detections found under detections/"


@pytest.mark.parametrize("d", SIGMA, ids=lambda d: d.id)
def test_sigma_behaviour(d):
    positive = load_events(d.tests_dir / "sigma_positive.json")
    negative = load_events(d.tests_dir / "sigma_negative.json")
    assert positive and negative, "both positive and negative events are required"
    hits, false_hits = evaluate(d.sigma_text, positive, negative)
    assert hits >= 1, "rule did not fire on its positive events"
    assert false_hits == 0, f"rule fired {false_hits}x on negative (benign) events"


@pytest.mark.parametrize("d", SIGMA, ids=lambda d: d.id)
def test_sigma_each_positive_event_fires(d):
    """Every positive event must fire on its own, unless the rule is a correlation."""
    if "correlation:" in d.sigma_text:
        pytest.skip("correlation rules fire on the event set, not single events")
    positive = load_events(d.tests_dir / "sigma_positive.json")
    negative = load_events(d.tests_dir / "sigma_negative.json")
    for i, event in enumerate(positive):
        hits, _ = evaluate(d.sigma_text, [event], negative)
        assert hits == 1, f"positive event #{i} did not fire"


@pytest.mark.parametrize("d", YARA, ids=lambda d: d.id)
def test_yara_behaviour(d):
    rules = compile_rules(d.yara_file)
    spec = yaml.safe_load((d.tests_dir / "yara.yml").read_text(encoding="utf-8"))
    assert spec.get("positive") and spec.get("negative")
    for fixture in spec["positive"]:
        assert matching_rules(rules, build_fixture(fixture)), f"positive fixture '{fixture['name']}' did not match"
    for fixture in spec["negative"]:
        hits = matching_rules(rules, build_fixture(fixture))
        assert not hits, f"negative fixture '{fixture['name']}' matched {hits}"
