"""Intel pipeline tests. Fully offline: every feed is read from tests/fixtures/intel."""

from __future__ import annotations

import json
from datetime import date

import pytest

from foundry.catalog import REPO_ROOT, load_detections, load_yaml
from intel import feeds, gap_report, misp_export

FIX = REPO_ROOT / "tests" / "fixtures" / "intel"
TODAY = date(2026, 12, 5)


@pytest.fixture(scope="module")
def rows():
    kev = feeds.load_kev(FIX / "kev.json")
    epss = feeds.load_epss([], FIX / "epss.json")
    misp = feeds.load_misp_feed(local_dir=FIX / "misp_feed", since_days=60, today=TODAY)
    watchlist = load_yaml(gap_report.WATCHLIST)
    covered = gap_report.library_cves(load_detections())
    return {r.cve: r for r in gap_report.build_rows(kev, epss, misp, watchlist, covered, TODAY)}


def test_kev_parsing():
    kev = {e.cve: e for e in feeds.load_kev(FIX / "kev.json")}
    assert kev["CVE-2026-90001"].ransomware is True
    assert kev["CVE-2026-90002"].vendor_product == "OpenBSD OpenSSH"


def test_misp_feed_context():
    ctx = feeds.load_misp_feed(local_dir=FIX / "misp_feed", since_days=60, today=TODAY)
    assert set(ctx) == {"CVE-2026-90001"}  # the 2020 event is outside the window
    c = ctx["CVE-2026-90001"]
    assert c.threat_actors == {"Fixture Panda"}
    assert c.malware == {"Fixture Webshell"}  # tag on an object attribute
    assert c.techniques == {"T1190"}


def test_classification(rows):
    assert rows["CVE-2026-132165"].status == "covered"
    assert rows["CVE-2026-132165"].detections == ["DF-0014"]
    assert rows["CVE-2026-90001"].status == "generic"      # WordPress -> web watch area -> DF-0010
    assert rows["CVE-2026-90002"].status == "gap"          # OpenSSH, no generic detection
    assert rows["CVE-2026-90003"].status == "generic"      # Windows kernel
    assert "CVE-2026-90004" not in rows                    # Cisco is not watched
    # library CVEs that are not in KEV are still reported
    assert rows["CVE-2026-123158"].status == "library"


def test_priority(rows):
    r = rows["CVE-2026-90001"]
    # 40 KEV + 15 ransomware + round(25 * 0.98) + 10 recent + 5 MISP + 5 actor/malware
    assert r.priority == 40 + 15 + 24 + 10 + 5 + 5
    assert rows["CVE-2026-90002"].priority == 40 + round(25 * 0.7) + 5  # 34 days old, no MISP
    assert gap_report.priority(False, False, None, "", None, TODAY) == 0


def test_report_files(tmp_path):
    md, js = tmp_path / "CVE.md", tmp_path / "cve.json"
    assert gap_report.main([
        "--kev-file", str(FIX / "kev.json"), "--epss-file", str(FIX / "epss.json"),
        "--misp-dir", str(FIX / "misp_feed"), "--misp-days", "60", "--today", "2026-12-05",
        "--out-md", str(md), "--out-json", str(js),
    ]) == 0
    text = md.read_text()
    assert "CVE-2026-132165" in text and "DF-0014" in text
    data = json.loads(js.read_text())
    assert {r["cve"] for r in data["rows"]} >= {"CVE-2026-90001", "CVE-2026-90002"}


def test_issue_selection(rows, capsys):
    watchlist = load_yaml(gap_report.WATCHLIST)
    opened = gap_report.open_issues(sorted(rows.values(), key=lambda r: -r.priority), watchlist, dry_run=True, today=TODAY)
    assert opened == ["CVE-2026-90002"]  # the only gap above the threshold
    assert "would open: CVE gap: CVE-2026-90002" in capsys.readouterr().out
    assert "CVE-2026-90002" in gap_report.issue_body(rows["CVE-2026-90002"])
    # gaps older than the report window never open issues, whatever their score
    later = gap_report.open_issues(list(rows.values()), {**watchlist, "report": {**watchlist["report"], "recent_days": 7}},
                                   dry_run=True, today=TODAY)
    assert later == []


def test_misp_export(tmp_path):
    detections = {d.id: d for d in load_detections()}
    event = misp_export.event_for(detections["DF-0014"])["Event"]
    types = {a["type"] for a in event["Attribute"]}
    assert {"sigma", "vulnerability", "link"} <= types
    tags = {t["name"] for t in event["Tag"]}
    assert 'misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"' in tags
    # deterministic: same detection, same UUIDs
    again = misp_export.event_for(detections["DF-0014"])["Event"]
    assert again["uuid"] == event["uuid"]
    assert [a["uuid"] for a in again["Attribute"]] == [a["uuid"] for a in event["Attribute"]]

    yara_event = misp_export.event_for(detections["DF-0002"])["Event"]
    assert "yara" in {a["type"] for a in yara_event["Attribute"]}
    assert 'misp-galaxy:threat-actor="APT41"' in {t["name"] for t in yara_event["Tag"]}

    misp_export.write_feed([misp_export.event_for(d) for d in detections.values()], tmp_path)
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert len(manifest) == len(detections)
    for uuid in manifest:
        assert (tmp_path / f"{uuid}.json").exists()
