"""CVE coverage and gap report.

Joins three sources and compares them with the detection library:

- CISA KEV: which CVEs are exploited in the wild (and used by ransomware)
- FIRST EPSS: how likely exploitation is in the next 30 days
- MISP (CIRCL OSINT feed, optional live instance): which actors, malware and techniques use them

Every KEV entry whose vendor/product matches ``intel/watchlist.yml`` is classified as

    covered   a detection lists the CVE in detection.yml `cves`
    generic   no CVE-specific rule, but a generic detection for that product class applies
    gap       nothing in the library would see it

and gets a priority score (0-100). Output: ``coverage/CVE_COVERAGE.md`` and
``coverage/cve-coverage.json``. With ``--open-issues`` the highest-priority gaps become GitHub
issues labelled ``cve-gap`` (deduplicated, capped per run).

    python -m intel.gap_report                       # live feeds
    python -m intel.gap_report --kev-file kev.json --epss-file epss.json --misp-dir feed/
    python -m intel.gap_report --open-issues         # needs GITHUB_TOKEN and GITHUB_REPOSITORY
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import requests

from foundry.catalog import REPO_ROOT, load_detections, load_yaml

from . import feeds

WATCHLIST = REPO_ROOT / "intel" / "watchlist.yml"
OUT_MD = REPO_ROOT / "coverage" / "CVE_COVERAGE.md"
OUT_JSON = REPO_ROOT / "coverage" / "cve-coverage.json"
ISSUE_LABEL = "cve-gap"


@dataclass
class CveRow:
    cve: str
    status: str                      # covered | generic | gap | library (covered, not in KEV)
    priority: int
    watch: str = ""
    vendor_product: str = ""
    name: str = ""
    date_added: str = ""
    kev: bool = False
    ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None
    detections: list[str] = field(default_factory=list)
    threat_actors: list[str] = field(default_factory=list)
    malware: list[str] = field(default_factory=list)
    misp_events: list[dict[str, str]] = field(default_factory=list)
    description: str = ""


def priority(kev: bool, ransomware: bool, epss_pct: float | None, date_added: str,
             misp: feeds.MispContext | None, today: date) -> int:
    """0-100. KEV is the base; ransomware use, EPSS, recency and MISP sightings add to it."""
    score = 40 if kev else 0
    score += 15 if ransomware else 0
    score += round(25 * (epss_pct or 0.0))
    if date_added:
        age = (today - date.fromisoformat(date_added)).days
        score += 10 if age <= 30 else 5 if age <= 90 else 0
    if misp and misp.events:
        score += 5 + (5 if misp.threat_actors or misp.malware else 0)
    return min(score, 100)


def library_cves(detections) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for d in detections:
        for cve in d.meta.get("cves", []) or []:
            out.setdefault(cve.upper(), []).append(d.id)
    return out


def build_rows(kev: list[feeds.KevEntry], epss: dict[str, feeds.Epss], misp: dict[str, feeds.MispContext],
               watchlist: dict[str, Any], covered: dict[str, list[str]], today: date) -> list[CveRow]:
    watch = [(w, re.compile(w["match"], re.IGNORECASE)) for w in watchlist["watch"]]
    rows: dict[str, CveRow] = {}
    for entry in kev:
        matched = next((w for w, rx in watch if rx.search(entry.vendor_product)), None)
        if not matched and entry.cve not in covered:
            continue
        ctx = misp.get(entry.cve)
        score = epss.get(entry.cve)
        if entry.cve in covered:
            status, dets = "covered", covered[entry.cve]
        elif matched and matched.get("generic"):
            status, dets = "generic", list(matched["generic"])
        else:
            status, dets = "gap", []
        rows[entry.cve] = CveRow(
            cve=entry.cve, status=status,
            priority=priority(True, entry.ransomware, score.percentile if score else None, entry.date_added, ctx, today),
            watch=matched["name"] if matched else "", vendor_product=entry.vendor_product, name=entry.name,
            date_added=entry.date_added, kev=True, ransomware=entry.ransomware,
            epss=score.score if score else None, epss_percentile=score.percentile if score else None,
            detections=dets, description=entry.description,
            threat_actors=sorted(ctx.threat_actors) if ctx else [], malware=sorted(ctx.malware) if ctx else [],
            misp_events=ctx.events[:5] if ctx else [],
        )
    # CVEs the library covers that are not (yet) in KEV are still part of the picture.
    for cve, dets in covered.items():
        if cve in rows:
            continue
        ctx, score = misp.get(cve), epss.get(cve)
        rows[cve] = CveRow(
            cve=cve, status="library", detections=dets,
            priority=priority(False, False, score.percentile if score else None, "", ctx, today),
            epss=score.score if score else None, epss_percentile=score.percentile if score else None,
            threat_actors=sorted(ctx.threat_actors) if ctx else [], malware=sorted(ctx.malware) if ctx else [],
            misp_events=ctx.events[:5] if ctx else [],
        )
    return sorted(rows.values(), key=lambda r: (-r.priority, r.cve))


# --------------------------------------------------------------------------- output

def _epss(row: CveRow) -> str:
    return "n/a" if row.epss is None else f"{row.epss:.3f} ({row.epss_percentile * 100:.0f}th pct)"


def _context(row: CveRow) -> str:
    bits = []
    if row.ransomware:
        bits.append("ransomware")
    bits += row.threat_actors[:3] + row.malware[:3]
    return ", ".join(bits) or "-"


def _det_links(row: CveRow, paths: dict[str, str]) -> str:
    return ", ".join(f"[{d}](../{paths[d]})" if d in paths else d for d in row.detections) or "-"


def render_markdown(rows: list[CveRow], watchlist: dict[str, Any], paths: dict[str, str],
                    today: date, sources: dict[str, str]) -> str:
    recent_days = watchlist["report"]["recent_days"]
    cutoff = (today - timedelta(days=recent_days)).isoformat()
    kev_rows = [r for r in rows if r.kev]
    out = [
        "# CVE coverage",
        "",
        f"Generated {today.isoformat()} by `python -m intel.gap_report`. Do not edit by hand.",
        "",
        "Exploited vulnerabilities (CISA KEV) in the product classes this library watches "
        "(`intel/watchlist.yml`), joined with EPSS and MISP context.",
        "",
        "| Status | Meaning |",
        "|---|---|",
        "| covered | a detection in this repo targets the CVE |",
        "| generic | no CVE-specific rule, a generic post-exploitation detection applies |",
        "| gap | nothing in the library would see it |",
        "",
        "Sources: " + ", ".join(f"{k} {v}" for k, v in sources.items()),
        "",
        "## Summary",
        "",
        "| Watch area | KEV CVEs | Covered | Generic | Gap |",
        "|---|---:|---:|---:|---:|",
    ]
    for w in watchlist["watch"]:
        mine = [r for r in kev_rows if r.watch == w["name"]]
        count = lambda s: sum(r.status == s for r in mine)  # noqa: E731
        out.append(f"| {w['name']} | {len(mine)} | {count('covered')} | {count('generic')} | {count('gap')} |")
    out += ["", "## Covered by this library", "",
            "| CVE | Product | KEV | EPSS | Context | Detections |", "|---|---|---|---|---|---|"]
    for r in sorted((r for r in rows if r.status in ("covered", "library")), key=lambda r: r.cve):
        out.append(f"| {r.cve} | {r.vendor_product or '-'} | {'yes' if r.kev else 'no'} | {_epss(r)} | "
                   f"{_context(r)} | {_det_links(r, paths)} |")
    out += ["", f"## Added to KEV in the last {recent_days} days", "",
            "| Priority | CVE | Product | Added | EPSS | Context | Status | Detections |",
            "|---:|---|---|---|---|---|---|---|"]
    recent = [r for r in kev_rows if r.date_added >= cutoff]
    for r in recent:
        out.append(f"| {r.priority} | {r.cve} | {r.vendor_product} | {r.date_added} | {_epss(r)} | "
                   f"{_context(r)} | {r.status} | {_det_links(r, paths)} |")
    if not recent:
        out.append("| - | none | | | | | | |")
    out += ["", "## Top open gaps (all time)", "",
            "| Priority | CVE | Product | Added | EPSS | Context |", "|---:|---|---|---|---|---|"]
    for r in [r for r in kev_rows if r.status == "gap"][:25]:
        out.append(f"| {r.priority} | {r.cve} | {r.vendor_product} | {r.date_added} | {_epss(r)} | {_context(r)} |")
    out += ["", "Priority = 40 for KEV, +15 known ransomware use, +25 x EPSS percentile, "
            "+10 if added in the last 30 days (+5 within 90), +5 MISP sighting, +5 if MISP names an actor or malware.",
            ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- GitHub issues

def _github(method: str, path: str, token: str, **kwargs) -> requests.Response:
    response = requests.request(method, f"https://api.github.com{path}", timeout=60, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": feeds.USER_AGENT}, **kwargs)
    response.raise_for_status()
    return response


def existing_issue_cves(repo: str, token: str) -> set[str]:
    seen: set[str] = set()
    page = 1
    while True:
        batch = _github("GET", f"/repos/{repo}/issues", token,
                        params={"labels": ISSUE_LABEL, "state": "all", "per_page": 100, "page": page}).json()
        for issue in batch:
            seen |= {c.upper() for c in feeds.CVE_RE.findall(issue.get("title", ""))}
        if len(batch) < 100:
            return seen
        page += 1


def issue_body(row: CveRow) -> str:
    lines = [
        f"**{row.cve}** — {row.name}",
        "",
        f"- Product: {row.vendor_product}",
        f"- Added to CISA KEV: {row.date_added}" + (" (known ransomware use)" if row.ransomware else ""),
        f"- EPSS: {_epss(row)}",
        f"- Watch area: {row.watch}",
        f"- Priority score: {row.priority}",
    ]
    if row.threat_actors or row.malware:
        lines.append(f"- MISP context: {', '.join(row.threat_actors + row.malware)}")
    for ev in row.misp_events:
        lines.append(f"  - MISP event {ev['uuid']}: {ev['info']} ({ev['date']})")
    lines += [
        "", row.description, "",
        "### To do",
        "- [ ] Decide whether the exploitation is visible in logs we collect (web, auth, process, network)",
        "- [ ] If yes: `python -m foundry new <platform> <slug>` and write Sigma + Wazuh with positive and negative tests",
        "- [ ] If no: close this issue with the reason (it stays deduplicated)",
        "",
        f"Opened by the weekly intel sync (`python -m intel.gap_report`). References: "
        f"https://nvd.nist.gov/vuln/detail/{row.cve} · https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ]
    return "\n".join(lines)


def open_issues(rows: list[CveRow], watchlist: dict[str, Any], dry_run: bool, today: date | None = None) -> list[str]:
    """Open issues for recent, high-priority gaps. Older gaps stay in the report only, so the
    weekly job does not slowly file the whole KEV back catalogue."""
    cfg = watchlist["report"]
    cutoff = ((today or date.today()) - timedelta(days=cfg["recent_days"])).isoformat()
    candidates = [r for r in rows if r.status == "gap" and r.priority >= cfg["issue_min_priority"]
                  and r.date_added >= cutoff]
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not dry_run and not (repo and token):
        raise SystemExit("--open-issues needs GITHUB_REPOSITORY and GITHUB_TOKEN (or use --dry-run)")
    seen = set() if dry_run else existing_issue_cves(repo, token)
    opened = []
    for row in candidates:
        if len(opened) >= cfg["max_issues_per_run"]:
            break
        if row.cve in seen:
            continue
        title = f"CVE gap: {row.cve} ({row.vendor_product})"
        if dry_run:
            print(f"would open: {title} [priority {row.priority}]")
        else:
            _github("POST", f"/repos/{repo}/issues", token,
                    json={"title": title, "body": issue_body(row), "labels": [ISSUE_LABEL]})
            print(f"opened: {title}")
        opened.append(row.cve)
    return opened


# --------------------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m intel.gap_report", description=__doc__.split("\n")[0])
    parser.add_argument("--kev-file", type=Path, help="saved known_exploited_vulnerabilities.json")
    parser.add_argument("--epss-file", type=Path, help="saved EPSS API response")
    parser.add_argument("--no-epss", action="store_true", help="skip EPSS")
    parser.add_argument("--misp-dir", type=Path, help="saved MISP feed directory (manifest.json + events)")
    parser.add_argument("--misp-feed", default=None, help=f"MISP feed URL (default: none; CIRCL is {feeds.CIRCL_FEED_URL})")
    parser.add_argument("--misp-days", type=int, default=30)
    parser.add_argument("--today", help="override today's date (YYYY-MM-DD), for reproducible reports")
    parser.add_argument("--open-issues", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="with --open-issues: print instead of creating")
    parser.add_argument("--out-md", type=Path, default=OUT_MD)
    parser.add_argument("--out-json", type=Path, default=OUT_JSON)
    args = parser.parse_args(argv)

    today = date.fromisoformat(args.today) if args.today else date.today()
    watchlist = load_yaml(WATCHLIST)
    detections = load_detections()
    covered = library_cves(detections)
    paths = {d.id: d.rel for d in detections}
    sources: dict[str, str] = {}

    kev = feeds.load_kev(args.kev_file)
    sources["CISA KEV"] = f"({len(kev)} entries)"

    wanted = {e.cve for e in kev} | set(covered)
    epss: dict[str, feeds.Epss] = {}
    if not args.no_epss:
        try:
            epss = feeds.load_epss(wanted, args.epss_file)
            sources["FIRST EPSS"] = f"({len(epss)} scores)"
        except requests.RequestException as exc:
            print(f"warning: EPSS unavailable ({exc}); continuing without it", file=sys.stderr)

    misp: dict[str, feeds.MispContext] = {}
    if args.misp_dir or args.misp_feed:
        try:
            misp = feeds.load_misp_feed(args.misp_feed or feeds.CIRCL_FEED_URL, args.misp_days,
                                         local_dir=args.misp_dir, today=today)
        except requests.RequestException as exc:
            print(f"warning: MISP feed unavailable ({exc}); continuing without it", file=sys.stderr)
    for cve, ctx in feeds.load_misp_instance(args.misp_days).items():
        merged = misp.setdefault(cve, feeds.MispContext())
        merged.events += ctx.events
        merged.threat_actors |= ctx.threat_actors
        merged.malware |= ctx.malware
        merged.techniques |= ctx.techniques
    if misp:
        sources["MISP"] = f"({len(misp)} CVEs with context)"

    rows = build_rows(kev, epss, misp, watchlist, covered, today)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(render_markdown(rows, watchlist, paths, today, sources), encoding="utf-8")
    args.out_json.write_text(json.dumps({"generated": today.isoformat(), "sources": sources,
                                         "rows": [asdict(r) for r in rows]}, indent=2) + "\n", encoding="utf-8")
    counts = {s: sum(r.status == s for r in rows) for s in ("covered", "generic", "gap", "library")}
    print(f"wrote {args.out_md.relative_to(REPO_ROOT) if args.out_md.is_relative_to(REPO_ROOT) else args.out_md}: "
          + ", ".join(f"{k}={v}" for k, v in counts.items()))

    if args.open_issues:
        open_issues(rows, watchlist, args.dry_run, today)
    return 0


if __name__ == "__main__":
    sys.exit(main())
