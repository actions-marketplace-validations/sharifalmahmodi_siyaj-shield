"""0.7.0 message-coverage benchmark: can a scam message hide its link?

Pre-registered bars (written before the fix, measured on 0.6.0 first):

B1 padding: a high impersonation URL placed after 5 / 20 / 50 unique
   benign URLs, or after 5 copies of one benign URL, in a scam-lexicon
   message must still verdict ``high`` (0.6.0 checked only the first 5
   extracted URLs, so position 6+ was never scored).
B2 bare-domain parity: every bare form in BARE_FORMS (Arab ccTLDs,
   common phishing gTLDs, multi-label hosts, bare userinfo, Unicode
   homograph label, www. form, trailing punctuation) must be extracted
   exactly as written and the message band must equal the direct
   check-url band for the same URL (0.6.0 extracted none of the
   ccTLD/gTLD forms outside its 13-TLD allowlist, truncated multi-label
   hosts, and kept trailing punctuation inside the URL).
B3 scan door: the same bare forms must be extracted by the CI scan
   extractor (0.6.0 extracted scheme/www only, so a bare impersonation
   domain in a README passed the gate unseen).
B4 controls unchanged: filenames/version strings extract nothing, a
   benign Arabic message and benign/official bare links stay ``low``.
B5 bounded work, honest coverage: with 150 unique benign URLs + the
   impersonation URL last, the message must still verdict ``high``
   (risk-prioritised selection under the full-check cap) and report how
   many unique URLs went unchecked; 150 benign URLs alone must report
   the unchecked count and must not verdict ``low`` (unchecked links
   floor the band at review — declared trade-off).

Headline TAQLID/model metrics are not re-run by this script.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from siyaj.engine import Engine
from siyaj.message import score_message
from siyaj.scan import extract_urls as scan_extract

EVIL = "https://alrajhi-secure-verify.xyz/login"
LURE = "عميلنا العزيز سيتم إيقاف حسابك، حدّث بياناتك "
BARE_FORMS = [
    "alrajhi-secure.ye/login", "alrajhi-secure.jo/login",
    "alrajhi-secure.qa/login", "alrajhi-secure.kw/login",
    "alrajhi-secure.ma/login", "alrajhi-secure.dz/login",
    "alrajhi-secure.lb/login", "alrajhi-secure.app/login",
    "alrajhi-secure.live/login", "alrajhi-secure.cc/login",
    "alrajhi-secure.me/login", "alrajhi-secure.io/login",
    "sub.alrajhi-secure.xyz/login", "login.alrajhi-secure.com.sa/x",
    "alrajhi-secure.gov.sa/login", "arabbank.com@evil.xyz/login",
    "аlrajhi-secure.xyz/login",  # Cyrillic а
    "www.alrajhi-secure.ye/login",
]
CONTROLS_NO_EXTRACT = "README.md model.json action.yml pyproject.toml report.pdf v0.6.0"


def benign(n):
    return [f"https://example{i}.com/page" for i in range(n)]


def run():
    engine = Engine()
    out = {"evil_direct": {k: engine.check_url(EVIL)[k]
                           for k in ("score", "band")}}

    padding = {}
    for n in (5, 20, 50):
        v = engine.check_message(LURE + " ".join(benign(n) + [EVIL]))
        padding[f"unique_{n}"] = {"score": v["score"], "band": v["band"],
                                  "urls_extracted": len(v["message"]["urls"]),
                                  "url_verdicts": len(v["url_verdicts"])}
    v = engine.check_message(LURE + " ".join(["https://example.com"] * 5
                                             + [EVIL]))
    padding["duplicates_5"] = {"score": v["score"], "band": v["band"],
                               "urls_extracted": len(v["message"]["urls"]),
                               "url_verdicts": len(v["url_verdicts"])}
    out["padding"] = padding

    bare = []
    for form in BARE_FORMS:
        extracted = score_message(f"حدّث بياناتك {form} الآن")["urls"]
        direct = engine.check_url(form)
        msg = engine.check_message(LURE + form)
        bare.append({"form": form, "extracted": extracted,
                     "direct_band": direct["band"],
                     "message_band": msg["band"],
                     "message_score": msg["score"]})
    out["bare_forms"] = bare
    out["bare_exact_extracted"] = sum(
        1 for b in bare if b["extracted"] == [b["form"]])
    out["bare_band_parity"] = sum(
        1 for b in bare if b["message_band"] == b["direct_band"])
    out["trailing_punctuation"] = {
        "paren": score_message("(alrajhi-secure.xyz/login)")["urls"],
        "arabic_comma": score_message("رابط alrajhi-secure.xyz، الآن")["urls"],
    }
    out["scan_bare_extracted"] = sum(
        1 for form in BARE_FORMS
        if scan_extract(f"see {form} now"))

    out["controls"] = {
        "filenames_extracted": score_message(CONTROLS_NO_EXTRACT)["urls"],
        "scan_filenames_extracted": scan_extract(CONTROLS_NO_EXTRACT),
        "benign_arabic_band": engine.check_message(
            "موعدنا غداً الساعة الخامسة إن شاء الله")["band"],
        "official_bare": {k: engine.check_message(
            "ادخل من arabbank.com الرسمي")[k] for k in ("score", "band")},
        "benign_links_band": engine.check_message(
            "روابط https://example.com و https://example.org/page")["band"],
    }

    t0 = time.perf_counter()
    v = engine.check_message(LURE + " ".join(benign(150) + [EVIL]))
    out["cap_evil_last"] = {
        "score": v["score"], "band": v["band"],
        "url_verdicts": len(v["url_verdicts"]),
        "urls_unchecked": v.get("urls_unchecked"),
        "seconds": round(time.perf_counter() - t0, 3)}
    t0 = time.perf_counter()
    v = engine.check_message("روابط " + " ".join(benign(150)))
    out["cap_benign_only"] = {
        "score": v["score"], "band": v["band"],
        "url_verdicts": len(v["url_verdicts"]),
        "urls_unchecked": v.get("urls_unchecked"),
        "seconds": round(time.perf_counter() - t0, 3)}
    out["legacy_0.6.0_measured"] = {
        "padding_band_all": "review", "padding_score_all": 0.5091,
        "bare_exact_extracted": "2/18", "bare_band_parity": "5/18",
        "scan_bare_extracted": "1/18",
        "cap_evil_last_band": "review", "urls_unchecked": "not reported"}
    out["headline_metrics"] = "unchanged (declared, not re-run)"
    return out


def check_bars(out):
    assert all(p["band"] == "high" for p in out["padding"].values()), "B1"
    assert out["bare_exact_extracted"] == len(BARE_FORMS), "B2 extraction"
    assert out["bare_band_parity"] == len(BARE_FORMS), "B2 parity"
    assert out["trailing_punctuation"] == {
        "paren": ["alrajhi-secure.xyz/login"],
        "arabic_comma": ["alrajhi-secure.xyz"]}, "B2 punctuation"
    assert out["scan_bare_extracted"] == len(BARE_FORMS), "B3"
    c = out["controls"]
    assert c["filenames_extracted"] == [] and \
        c["scan_filenames_extracted"] == [], "B4 filenames"
    assert c["benign_arabic_band"] == "low" and \
        c["official_bare"]["band"] == "low" and \
        c["benign_links_band"] == "low", "B4 controls"
    assert out["cap_evil_last"]["band"] == "high", "B5 evil last"
    assert out["cap_evil_last"]["urls_unchecked"] == 51, "B5 unchecked"
    assert out["cap_benign_only"]["band"] == "review", "B5 floor"
    assert out["cap_benign_only"]["urls_unchecked"] == 50, "B5 count"


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, ensure_ascii=False, indent=1))
    check_bars(result)
    print("ALL BARS PASS")
