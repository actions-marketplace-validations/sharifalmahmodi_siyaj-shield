"""0.6.0 scan-gate benchmark: fixture corpus + self-scan, timed.

Legacy (0.5.0, measured live before the fix, preregistered in the
pipeline work dir): check-url on a high URL exited 0, no scan
subcommand (argparse exit 2), no action.yml. This script measures the
fixed door only; headline TAQLID/model metrics are unchanged.
"""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from siyaj.engine import Engine
from siyaj.scan import format_sarif, scan_paths

FIXTURE = {
    "links.md": (
        "[bank](https://www.arabbank.com)\n"
        "[evil](https://alrajhi-secure-verify.xyz/login)\n"
        '<a href="https://absher.secure-update.top/">verify</a>\n'
        "رابط التحديث https://paypal-secure.example.com/login الآن\n"
        "official www.stcpay.com.sa\n"
        "docs https://github.com/sharifalmahmodi/siyaj-shield\n"
        "quoted example https://alrajhi-secure.xyz/login <!-- siyaj:allow -->\n"),
    "notes.txt": "mirror at http://[::1]/login and https://www.paypal.com\n",
}
PLANTED_HIGH = 4  # 3 impersonation + 1 localhost IP (high by design)


def main():
    engine = Engine()
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in FIXTURE.items():
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        t0 = time.perf_counter()
        result = scan_paths(engine, [tmp])
        fixture_s = time.perf_counter() - t0
    sarif = format_sarif(result, "0.6.0")
    root = os.path.join(os.path.dirname(__file__), "..")
    t0 = time.perf_counter()
    self_scan = scan_paths(
        engine,
        [os.path.join(root, p) for p in ("README.md", "docs", "examples")],
        allow_hosts=[l.split("#")[0].strip() for l in
                     open(os.path.join(root, ".siyaj-allow")) if l.split("#")[0].strip()])
    self_s = time.perf_counter() - t0
    out = {
        "legacy_0.5.0_measured_live": {
            "check_url_high_exit": 0, "scan_subcommand": "absent (exit 2)",
            "action_yml": "absent"},
        "fixture": {
            "planted_high": PLANTED_HIGH,
            "blocking": result["blocking"],
            "suppressed": len(result["suppressed"]),
            "counters": result["counters"],
            "sarif_results": len(sarif["runs"][0]["results"]),
            "seconds": round(fixture_s, 3)},
        "self_scan_readme_docs_examples": {
            "blocking": self_scan["blocking"],
            "suppressed_declared": len(self_scan["suppressed"]),
            "counters": self_scan["counters"],
            "seconds": round(self_s, 3)},
        "headline_metrics": "unchanged (declared, not re-run)",
    }
    print(json.dumps(out, ensure_ascii=False, indent=1))
    assert result["blocking"] == PLANTED_HIGH
    assert self_scan["blocking"] == 0


if __name__ == "__main__":
    main()
