"""Repository link scanning: the CI gate door (0.6.0).

Extracts URLs from text files (Markdown, HTML, docs, source comments),
scores each with the same Engine as check-url, and reports file:line
findings. Exit semantics live in the CLI: 1 when any unsuppressed finding
reaches the --fail-on threshold, 0 clean, 3 contract refusal.

Suppression is explicit and counted, never silent: an inline
``siyaj:allow`` marker on the line, or a host listed in --allow-file
(exact host or a subdomain of a listed host). This exists so security
documentation can quote example phishing URLs without disabling the gate.

Declared limits: regex extraction over text only — no JavaScript
rendering, no redirect following, no fetching of the scanned URLs.
Obfuscated or split-across-lines URLs are missed; the gate scores the
link as written, offline.
"""
from __future__ import annotations

import os
import re

from .request import RequestError

# http(s) URL, allowing a bracketed IPv6 host; or a bare www. host.
_URL_RE = re.compile(
    r"https?://(?:\[[0-9a-fA-F:]+\]|[^\s<>\"'\)\]}]+)"
    r"(?:[^\s<>\"'\)\]}]*)"
    r"|www\.[^\s<>\"'\)\]}]+",
    re.IGNORECASE)
_TRAILING = ".,;:!?`~*_،؛؟»"
_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
              "build", "dist", ".tox"}
_BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
               ".zip", ".gz", ".tar", ".whl", ".pyc", ".so", ".dll",
               ".exe", ".db", ".sqlite", ".woff", ".woff2", ".mp4"}
_MAX_BYTES = 2_000_000
BANDS = {"high": 0.75, "review": 0.45, "low": 0.0}


def parse_fail_on(value: str) -> float:
    if value in BANDS:
        return BANDS[value]
    try:
        threshold = float(value)
    except (TypeError, ValueError):
        raise RequestError("fail-on", f"expected high|review|low or a number 0-1, got {value!r}")
    if not 0.0 <= threshold <= 1.0:
        raise RequestError("fail-on", f"threshold {threshold} outside 0-1")
    return threshold


def load_allow_file(path: str) -> list[str]:
    if not os.path.isfile(path):
        raise RequestError("allow-file", f"no such file {path!r}")
    hosts = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            host = line.split("#", 1)[0].strip().lower().rstrip(".")
            if host:
                hosts.append(host)
    return hosts


def _allowed(host: str, allow_hosts: list[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == h or host.endswith("." + h) for h in allow_hosts)


def extract_urls(line: str) -> list[str]:
    urls = []
    for match in _URL_RE.finditer(line):
        url = match.group(0).rstrip(_TRAILING)
        # A closing paren swallowed from Markdown [text](url) is already
        # excluded; an unmatched ')' inside a path is kept only if balanced.
        while url.endswith(")") and url.count("(") < url.count(")"):
            url = url[:-1]
        if url:
            urls.append(url if "://" in url else "https://" + url)
    return urls


def _iter_files(paths: list[str]):
    for path in paths:
        if os.path.isfile(path):
            yield path
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                for name in sorted(files):
                    yield os.path.join(root, name)
        else:
            raise RequestError("paths", f"no such file or directory {path!r}")


def scan_paths(engine, paths, fail_on=0.75, allow_hosts=()) -> dict:
    """Scan files/directories; returns findings + honest counters."""
    findings, suppressed = [], []
    counters = {"files_scanned": 0, "files_skipped_binary": 0,
                "files_skipped_large": 0, "urls_found": 0,
                "urls_unique": 0, "urls_invalid": 0}
    cache: dict[str, dict | None] = {}
    for path in _iter_files(list(paths)):
        if os.path.splitext(path)[1].lower() in _BINARY_EXT:
            counters["files_skipped_binary"] += 1
            continue
        try:
            if os.path.getsize(path) > _MAX_BYTES:
                counters["files_skipped_large"] += 1
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise RequestError("paths", f"cannot read {path!r}: {exc.strerror}")
        if b"\x00" in raw:
            counters["files_skipped_binary"] += 1
            continue
        counters["files_scanned"] += 1
        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for url in extract_urls(line):
                counters["urls_found"] += 1
                if url not in cache:
                    try:
                        cache[url] = engine.check_url(url)
                    except RequestError:
                        cache[url] = None
                        counters["urls_invalid"] += 1
                verdict = cache[url]
                if verdict is None:
                    continue
                finding = {
                    "file": path, "line": lineno, "url": url,
                    "host": verdict["host"], "score": verdict["score"],
                    "band": verdict["band"], "brand": verdict["brand"],
                    "official": verdict["official"],
                    "reasons_en": verdict["reasons_en"],
                    "reasons_ar": verdict["reasons_ar"],
                }
                if "siyaj:allow" in line:
                    finding["suppressed_by"] = "inline siyaj:allow"
                    suppressed.append(finding)
                elif _allowed(verdict["host"], list(allow_hosts)):
                    finding["suppressed_by"] = "allow-file"
                    suppressed.append(finding)
                else:
                    findings.append(finding)
    counters["urls_unique"] = len(cache)
    findings.sort(key=lambda f: (-f["score"], f["file"], f["line"]))
    blocking = [f for f in findings if f["score"] >= fail_on]
    return {"findings": findings, "suppressed": suppressed,
            "blocking": len(blocking), "fail_on": fail_on,
            "counters": counters}


def format_text(result: dict) -> str:
    lines = []
    for f in result["findings"]:
        if f["band"] == "low":
            continue
        lines.append(
            f"{f['file']}:{f['line']}: {f['band']} {f['score']:.3f} "
            f"{f['url']} (brand: {f['brand'] or '-'})")
    c = result["counters"]
    lines.append(
        f"siyaj scan: {c['files_scanned']} files, {c['urls_found']} URLs "
        f"({c['urls_unique']} unique, {c['urls_invalid']} invalid), "
        f"{result['blocking']} blocking at fail-on>={result['fail_on']}, "
        f"{len(result['suppressed'])} suppressed (declared)")
    return "\n".join(lines)


def format_sarif(result: dict, version: str) -> dict:
    rules = [
        {"id": "SIYAJ001", "name": "BrandImpersonationHigh",
         "shortDescription": {"text": "Link scores high for Arab brand "
                              "impersonation / phishing (Siyaj TAQLID)"},
         "defaultConfiguration": {"level": "error"}},
        {"id": "SIYAJ002", "name": "BrandImpersonationReview",
         "shortDescription": {"text": "Link scores review for Arab brand "
                              "impersonation / phishing (Siyaj TAQLID)"},
         "defaultConfiguration": {"level": "warning"}},
    ]
    results = []
    for f in result["findings"]:
        if f["band"] == "low":
            continue
        results.append({
            "ruleId": "SIYAJ001" if f["band"] == "high" else "SIYAJ002",
            "level": "error" if f["band"] == "high" else "warning",
            "message": {"text": f"{f['url']} scores {f['score']:.3f} "
                        f"({f['band']}); brand: {f['brand'] or '-'}; "
                        + "; ".join(f["reasons_en"])},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": f["line"]}}}],
            "properties": {"score": f["score"], "band": f["band"],
                           "brand": f["brand"], "host": f["host"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Siyaj", "version": version,
                "informationUri":
                    "https://github.com/sharifalmahmodi/siyaj-shield",
                "rules": rules}},
            "results": results,
            "properties": {"counters": result["counters"],
                           "suppressed": len(result["suppressed"]),
                           "fail_on": result["fail_on"]},
        }],
    }
