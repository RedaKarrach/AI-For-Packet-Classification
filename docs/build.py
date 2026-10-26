"""Rebuild the GitHub Pages demo in docs/: run the tests, then the analysis.

    uv run python docs/build.py data/UNSW_NB15_testing-set.csv

Writes docs/tests.json (the test results the page shows as proof), docs/demo.json (the
report) and the page itself. Exits with an error if a test fails, so a broken build is
never published.
"""

from __future__ import annotations

import json
import platform
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def run_tests() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        xml = Path(tmp) / "junit.xml"
        t0 = time.time()
        code = subprocess.call([sys.executable, "-m", "pytest", "-q", f"--junitxml={xml}"], cwd=ROOT)
        seconds = time.time() - t0
        suite = ET.parse(xml).getroot()
    groups: dict[str, list] = defaultdict(list)
    for case in suite.iter("testcase"):
        file = case.get("classname", "").split(".")[-1]
        ok = not any(child.tag in ("failure", "error") for child in case)
        if any(child.tag == "skipped" for child in case):
            continue
        name = case.get("name", "").removeprefix("test_").replace("_", " ")
        groups[file].append({"name": name, "ok": ok, "seconds": round(float(case.get("time", 0)), 2)})
    total = sum(len(v) for v in groups.values())
    passed = sum(t["ok"] for v in groups.values() for t in v)
    return {"total": total, "passed": passed, "failed": total - passed, "seconds": round(seconds, 1),
            "date": time.strftime("%Y-%m-%d"), "python": platform.python_version(), "exit_code": code,
            "groups": [{"file": f, "tests": v} for f, v in groups.items()]}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tests = run_tests()
    (DOCS / "tests.json").write_text(json.dumps(tests, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"tests: {tests['passed']}/{tests['total']} passed")
    if tests["failed"] or tests["exit_code"]:
        print("not rebuilding the demo: fix the failing tests first")
        return 1
    return subprocess.call(["flowmap", "export-web", sys.argv[1], "--out", str(DOCS / "demo.json")], cwd=ROOT)


if __name__ == "__main__":
    sys.exit(main())
