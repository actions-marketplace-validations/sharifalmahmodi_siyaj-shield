"""Scoring engine: TAQLID + lexical model + message lexicon -> verdict.

Bands are deliberately conservative: 'high' means block/warn, 'review'
means an analyst looks, 'low' means no action. A false block of a real
bank domain is the worst failure, so official domains always score low.
"""
from __future__ import annotations

import json
import math
import os

from .brands import BRANDS, Brand
from .features import FEATURE_NAMES, SHORTENERS, SUSPICIOUS_TLD, extract
from .message import score_message
from .request import RequestError, validate_text, validate_url
from .taqlid import LURE_WORDS, host_of, registrable_domain, score_url, skeleton

# Full-check cap for URLs embedded in one message (0.7.0). Before, only
# the first 5 extracted URLs were scored, so five benign links (or five
# copies of one) hid a sixth impersonation link entirely. Now every
# unique URL is scored up to this cap; beyond it, cheap risk signals
# choose which URLs get the full check and the rest are counted in
# ``urls_unchecked`` and floor the band at review (never silent low).
MAX_MESSAGE_URLS = 100

_MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.json")


class Engine:
    def __init__(self, brands=None, model_path=_MODEL_PATH):
        self.brands = brands or BRANDS
        with open(model_path, encoding="utf-8") as fh:
            self.model = json.load(fh)

    @classmethod
    def from_store(cls, store):
        engine = cls()
        engine.reload_from_store(store)
        return engine

    def reload_from_store(self, store):
        """Re-read the registry so brands added via the API score live,
        without a server restart (0.4.0; before, POST /api/brands wrote a
        row the running engine never saw)."""
        brands = [Brand(r["name_en"], r["name_ar"], r["domains"], r["tokens"],
                        r["variants"]) for r in store.list_brands()]
        self.brands = brands or BRANDS
        return len(self.brands)

    def url_probability(self, url: str, taqlid: dict) -> float:
        feats = extract(url, taqlid)
        z = self.model["intercept"]
        for name, mean, scale, coef in zip(self.model["features"],
                                           self.model["mean"],
                                           self.model["scale"],
                                           self.model["coef"]):
            z += coef * (feats[name] - mean) / (scale or 1.0)
        return 1.0 / (1.0 + math.exp(-z))

    def check_url(self, url: str) -> dict:
        url = validate_url(url)
        tq = score_url(url, self.brands)
        if tq["official"]:
            return {"input": url, "host": tq["host"], "score": 0.0,
                    "band": "low", "official": True, "brand": tq["brand"],
                    "brand_ar": tq["brand_ar"], "position": None,
                    "taqlid": 0.0, "url_model": 0.0,
                    "reasons_ar": ["النطاق رسمي للعلامة"],
                    "reasons_en": ["official domain for the brand"]}
        p_model = self.url_probability(url, tq)
        # TAQLID is the impersonation evidence; the lexical model is the
        # generic-phishing evidence. Either can convict; neither is hidden.
        score = max(p_model, tq["score"] ** 2)
        band = "high" if score >= 0.75 else "review" if score >= 0.45 else "low"
        reasons_ar, reasons_en = [], []
        if tq["score"] >= 0.6 and tq["brand"]:
            pos_ar = {"registrable": "في النطاق نفسه", "subdomain": "في نطاق فرعي",
                      "path": "في مسار الرابط",
                      "userinfo": "في جزء المستخدم من الرابط"}.get(tq["position"], "")
            reasons_ar.append(f"يشبه علامة {tq['brand_ar']} {pos_ar} (TAQLID {tq['score']:.2f})")
            reasons_en.append(f"looks like {tq['brand']} in {tq['position']} (TAQLID {tq['score']:.2f})")
        if p_model >= 0.6:
            reasons_ar.append(f"خصائص الرابط تشبه روابط التصيّد ({p_model:.2f})")
            reasons_en.append(f"URL lexical profile resembles phishing ({p_model:.2f})")
        if not reasons_ar:
            reasons_ar.append("لا أدلة انتحال أو تصيّد قوية")
            reasons_en.append("no strong impersonation or phishing evidence")
        return {"input": url, "host": tq["host"], "score": round(score, 4),
                "band": band, "official": False, "brand": tq["brand"],
                "brand_ar": tq["brand_ar"], "position": tq["position"],
                "taqlid": round(tq["score"], 4), "url_model": round(p_model, 4),
                "reasons_ar": reasons_ar, "reasons_en": reasons_en}

    def _url_priority(self, url: str, token_skeletons) -> int:
        """Cheap risk signals used only to choose which embedded URLs
        get a full check when a message carries more than the cap.
        Brand-token presence dominates: padding with benign links cannot
        outrank an impersonation link, and decoys carrying brand tokens
        or lure words are themselves scored."""
        points = 0
        if any(tok in skeleton(url) for tok in token_skeletons):
            points += 4
        authority = url.split("://", 1)[-1].split("/")[0]
        if "@" in authority:
            points += 2
        try:
            host = host_of(url)
        except ValueError:
            host = ""
        if "xn--" in host:
            points += 2
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLD:
            points += 2
        if host and all(c.isdigit() or c == "." for c in host):
            points += 2
        if registrable_domain(host) in SHORTENERS:
            points += 1
        if host.count("-") >= 2:
            points += 1
        lowered = url.lower()
        points += min(3, sum(1 for w in LURE_WORDS if w in lowered))
        return points

    def check_message(self, text: str) -> dict:
        text = validate_text(text)
        msg = score_message(text)
        # Embedded URLs are attacker text, not operator input: a malformed
        # one is skipped and counted, never a crash of the message check.
        # Duplicates collapse first (five copies of one benign link must
        # not consume the budget), then every unique URL is scored up to
        # MAX_MESSAGE_URLS, risk-prioritised beyond it (0.7.0).
        unique = list(dict.fromkeys(msg["urls"]))
        unchecked = 0
        if len(unique) > MAX_MESSAGE_URLS:
            token_skeletons = {skeleton(t) for b in self.brands
                               for t in b.all_tokens if len(skeleton(t)) >= 5}
            ranked = sorted(range(len(unique)),
                            key=lambda i: (-self._url_priority(
                                unique[i], token_skeletons), i))
            chosen = set(ranked[:MAX_MESSAGE_URLS])
            unchecked = len(unique) - MAX_MESSAGE_URLS
            unique = [u for i, u in enumerate(unique) if i in chosen]
        url_verdicts, refused = [], 0
        for u in unique:
            try:
                url_verdicts.append(self.check_url(u))
            except RequestError:
                refused += 1
        worst = max([v["score"] for v in url_verdicts], default=0.0)
        score = max(worst, msg["score"] * 0.8 if url_verdicts else msg["score"] * 0.6)
        if unchecked:
            # Links we did not score cannot clear the message: floor at
            # review and say how many went unchecked (declared 0.7.0).
            score = max(score, 0.45)
        band = "high" if score >= 0.75 else "review" if score >= 0.45 else "low"
        return {"input": text[:500], "score": round(score, 4), "band": band,
                "message": msg, "url_verdicts": url_verdicts,
                "urls_refused": refused,
                "urls_checked": len(url_verdicts) + refused,
                "urls_unchecked": unchecked,
                "urls_duplicates": len(msg["urls"]) - len(set(msg["urls"]))}
