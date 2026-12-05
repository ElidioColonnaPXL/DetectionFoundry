"""DetectionFoundry command line.

    python -m foundry validate              schema, ATT&CK, README and Wazuh static checks
    python -m foundry convert [--check]     Sigma -> SPL / KQL / Elastic queries
    python -m foundry coverage [--check]    ATT&CK Navigator layer + README catalog
    python -m foundry wazuh-test            replay Wazuh test cases in a Wazuh manager container (Docker)
    python -m foundry wazuh-bundle [DIR]    one deployable rules file + CDB lists
    python -m foundry new PLATFORM SLUG     scaffold a detection from templates/detection

Sigma and YARA behaviour tests run with pytest: ``python -m pytest``.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import uuid
from datetime import date
from pathlib import Path

from .catalog import DETECTIONS_DIR, REPO_ROOT, load_detections


def cmd_validate(args) -> int:
    from .validate import validate

    detections = load_detections()
    report = validate(detections)
    for where, problems in report.items():
        print(f"FAIL {where}")
        for p in problems:
            print(f"     - {p}")
    print(f"{len(detections)} detections checked, {len(report)} with problems")
    return 1 if report else 0


def cmd_convert(args) -> int:
    from .convert import run

    results = run(load_detections(), check=args.check)
    bad = [r for r in results if r.status in ("stale", "error", "missing-manual")]
    for r in results:
        if r.status in ("written", "stale", "error", "missing-manual") or args.verbose:
            print(f"{r.status:15} {r.detection.id} {r.target:9} {r.detail}")
    counts = {s: sum(r.status == s for r in results) for s in {r.status for r in results}}
    print("summary:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 1 if bad else 0


def cmd_coverage(args) -> int:
    from .coverage import run

    stale = run(load_detections(), check=args.check)
    for path in stale:
        print(("stale    " if args.check else "written  ") + path)
    if args.check and stale:
        print("Coverage artefacts are out of date: run `python -m foundry coverage`.")
        return 1
    return 0


def cmd_wazuh_test(args) -> int:
    from .wazuh_check import replay

    detections = load_detections()
    if args.only:
        detections = [d for d in detections if d.id in args.only]
    results = replay(detections, image=args.image)
    failed = 0
    for r in results:
        mark = "PASS" if r["ok"] else "FAIL"
        failed += not r["ok"]
        print(f"{mark} {r['detection']} {r['name']} (expected {r['expect']}, last rule {r['last_rule']})")
        for w in r["warnings"]:
            print(f"     ! {w}")
    print(f"{len(results)} Wazuh cases, {failed} failed")
    return 1 if failed or not results else 0


def cmd_wazuh_bundle(args) -> int:
    from .wazuh_check import bundle

    out = bundle(load_detections(), Path(args.out))
    print(f"written {out}")
    return 0


YARA_TEMPLATE = """import "pe"

rule DFX_Short_Rule_Name
{
    meta:
        id = "DF_XXXX"
        author = "Elidio Colonna (The Guarded Kernel)"
        description = "What this rule identifies"
        date = "YYYY-MM-DD"
        reference = "https://example.org"
        mitre_attack = "T0000"
    strings:
        $s1 = "replace-with-a-distinctive-string" ascii
        $s2 = "and-another-one" wide
    condition:
        pe.is_pe and filesize < 2MB and all of ($s*)
}
"""

YARA_TESTS_TEMPLATE = """# Built at test time into a minimal, non-executable PE. Never commit real samples.
positive:
  - name: all-strings-in-a-pe
    pe: true
    ascii: ["replace-with-a-distinctive-string"]
    wide: ["and-another-one"]
negative:
  - name: same-strings-outside-a-pe
    pe: false
    ascii: ["replace-with-a-distinctive-string"]
    wide: ["and-another-one"]
"""


def cmd_new(args) -> int:
    detections = load_detections()
    next_id = f"DF-{max((d.number for d in detections), default=0) + 1:04d}"
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", args.slug):
        print("slug must be lowercase-kebab-case")
        return 2
    target = DETECTIONS_DIR / args.platform / args.slug
    if target.exists():
        print(f"{target} already exists")
        return 2
    number = int(next_id.split("-")[1])
    replacements = {
        "DF-XXXX": next_id, "PLATFORM": args.platform, "YYYY-MM-DD": date.today().isoformat(),
        "SIGMA_UUID": str(uuid.uuid4()), "WAZUH_LAST": str(100000 + number * 10 + 9),
        "WAZUH_ID": str(100000 + number * 10),
    }
    shutil.copytree(REPO_ROOT / "templates" / "detection", target)
    for path in target.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            for old, new in replacements.items():
                text = text.replace(old, new)
            path.write_text(text, encoding="utf-8")
    if args.platform == "file":
        for name in ("sigma.yml", "wazuh.xml", "tests/sigma_positive.json", "tests/sigma_negative.json", "tests/wazuh.yml"):
            (target / name).unlink()
        yara = YARA_TEMPLATE.replace("DF_XXXX", next_id).replace("YYYY-MM-DD", replacements["YYYY-MM-DD"])
        (target / "yara.yar").write_text(yara, encoding="utf-8")
        (target / "tests" / "yara.yml").write_text(YARA_TESTS_TEMPLATE, encoding="utf-8")
    print(f"created {target.relative_to(REPO_ROOT)} as {next_id}")
    print("next: edit the files, then run `python -m foundry validate`, `python -m foundry convert` and `python -m pytest`")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m foundry", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate").set_defaults(func=cmd_validate)
    p = sub.add_parser("convert")
    p.add_argument("--check", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_convert)
    p = sub.add_parser("coverage")
    p.add_argument("--check", action="store_true")
    p.set_defaults(func=cmd_coverage)
    p = sub.add_parser("wazuh-test")
    p.add_argument("--image", default="wazuh/wazuh-manager:4.14.1")
    p.add_argument("--only", nargs="*", help="detection IDs to test")
    p.set_defaults(func=cmd_wazuh_test)
    p = sub.add_parser("wazuh-bundle")
    p.add_argument("out", nargs="?", default="build/wazuh")
    p.set_defaults(func=cmd_wazuh_bundle)
    p = sub.add_parser("new")
    p.add_argument("platform", choices=["windows", "linux", "web", "file"])
    p.add_argument("slug")
    p.set_defaults(func=cmd_new)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
