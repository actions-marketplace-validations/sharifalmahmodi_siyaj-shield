"""Arabic scam-message lexicon layer.

Transparent, auditable phrase categories for the SMS/WhatsApp lures that
deliver phishing links to Arab users. HONESTY: no openly licensed labeled
Arabic SMS corpus was found, so this layer is a lexicon with published
weights, NOT a validated classifier. It is reported as its own signal and
never blended silently into the URL model. Operators should calibrate it
on their own reported-message archive.
"""
from __future__ import annotations

import re

# category -> (weight, phrases in Arabic (dialects included) and Arabizi)
CATEGORIES = {
    "otp_request": (3.0, ["رمز التحقق", "كود التحقق", "رمز التأكيد", "الرمز السري",
                          "شارك الرمز", "أرسل الرمز", "otp", "verification code"]),
    "account_threat": (2.5, ["سيتم إيقاف حسابك", "تم تجميد حسابك", "حسابك موقوف",
                             "سيتم حظر", "إغلاق حسابك", "تم تعليق حسابك",
                             "account suspended", "account will be closed"]),
    "urgency": (1.5, ["عاجل", "فوراً", "فورا", "خلال 24 ساعة", "خلال ٢٤ ساعة",
                      "آخر فرصة", "ينتهي اليوم", "urgent", "immediately"]),
    "prize_lure": (2.0, ["مبروك ربحت", "لقد ربحت", "جائزة", "هدية مجانية",
                         "استلم هديتك", "كاش باك", "استرداد نقدي",
                         "you won", "claim your prize", "free gift"]),
    "bank_impersonation": (2.0, ["عميلنا العزيز", "عزيزي العميل", "إدارة البنك",
                                 "قسم الحماية", "فريق الأمان", "خدمة العملاء",
                                 "dear customer"]),
    "update_data": (2.5, ["حدّث بياناتك", "حدث بياناتك", "تحديث البيانات",
                          "أكد هويتك", "تحقق من هويتك", "استكمل بياناتك",
                          "update your information", "verify your identity"]),
    "delivery_lure": (1.5, ["طردك", "شحنتك", "رسوم التوصيل", "تعذر التوصيل",
                            "your parcel", "delivery fee"]),
    "job_investment": (1.5, ["ربح يومي", "دخل إضافي", "استثمار مضمون",
                            "مهام بسيطة", "اكسب من هاتفك", "daily profit"]),
}

# --- URL extraction (shared by the message and scan doors, 0.7.0) -------
# Before 0.7.0 the message extractor knew 13 TLDs and one label, so a
# bare ``alrajhi-secure.ye/login`` (or .jo/.qa/.app/.live/...) extracted
# nothing and was never scored, multi-label hosts were truncated
# (``alrajhi-secure.gov.sa`` -> ``gov.sa``), and trailing punctuation was
# kept inside the URL; the scan extractor knew scheme/www only, so a
# bare impersonation domain in a README passed the CI gate unseen.
# Bare hosts now require a known TLD (Arab ccTLDs + common/suspicious
# gTLDs) so filenames (README.md, model.json, report.pdf) and version
# strings still extract nothing; scheme/www forms accept any TLD.
# Declared limits: bare Arabic-script TLDs and bare hosts under TLDs
# outside this list are missed (scheme/www forms are not), and a bare
# filename whose extension is a real gTLD (archive.zip) extracts as a
# host — the scan door's counted suppression covers quoted examples.
_TLDS = (
    "sa eg ae qa kw om bh jo lb sy iq ye ps ma dz tn ly sd mr so dj km "
    "com net org info biz io co me cc tv app dev site online xyz top "
    "click loan win zip mov gq tk ml cf ga work party science cam rest "
    "uno sbs cfd bond quest lol icu live today world life fun shop "
    "store tech pro mobi name asia club vip pw link page website space "
    "host press wiki blog news email group company systems network "
    "digital solutions services support security finance bank money "
    "uk de fr nl es it us ca au jp kr in br mx za ng ke gh pk bd lk id "
    "my sg hk tw vn ph th tr ir il gr pt se no dk fi cz hu ro bg hr "
    "ua kz uz az ge am by al mk ba eu int gov edu mil ac"
    # md/rs/pl deliberately absent: README.md / main.rs / script.pl are
    # filenames far more often than bare hosts (scheme/www still match).
).split()
_LABEL = r"[a-z0-9\u0080-\uffff](?:[a-z0-9\u0080-\uffff-]*[a-z0-9\u0080-\uffff])?"
_HOST_KNOWN_TLD = (r"(?:%s\.)+(?:%s)(?![a-z0-9-])(?!\.[a-z0-9])"
                   % (_LABEL, "|".join(sorted(_TLDS, key=len, reverse=True))))
_URL_RE = re.compile(
    r"https?://(?:\[[0-9a-fA-F:]+\][^\s<>\"'\)\]}]*|[^\s<>\"'\)\]}]+)"
    r"|(?<![a-z0-9\u0080-\uffff_.\-/])www\.(?:%s\.)+%s"
    r"(?::\d{1,5})?(?:[/?#][^\s<>\"'\)\]}]*)?"
    r"|(?<![a-z0-9\u0080-\uffff_.\-/])(?:[^\s/@<>\"']+@)?%s"
    r"(?::\d{1,5})?(?:[/?#][^\s<>\"'\)\]}]*)?"
    % (_LABEL, _LABEL, _HOST_KNOWN_TLD),
    re.IGNORECASE)
_TRAILING = ".,;:!?`~*_،؛؟»«。．"


def extract_urls(text: str) -> list:
    """URLs as written: scheme, www. and bare-host forms.

    Trailing sentence punctuation (Latin and Arabic) and unbalanced
    closing brackets are not part of the URL.
    """
    urls = []
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(_TRAILING)
        for closer, opener in ((")", "("), ("]", "["), ("}", "{")):
            while url.endswith(closer) and url.count(opener) < url.count(closer):
                url = url[:-1].rstrip(_TRAILING)
        if url:
            urls.append(url)
    return urls


def normalize_ar(text: str) -> str:
    t = text.lower()
    t = re.sub(r"[\u064b-\u0652\u0640]", "", t)          # diacritics, tatweel
    t = t.translate(str.maketrans("إأآٱ", "اااا"))
    t = t.replace("ى", "ي").replace("ة", "ه")
    return re.sub(r"\s+", " ", t)


def score_message(text: str) -> dict:
    norm = normalize_ar(text)
    hits, raw = [], 0.0
    for cat, (weight, phrases) in CATEGORIES.items():
        for phrase in phrases:
            if normalize_ar(phrase) in norm:
                hits.append({"category": cat, "phrase": phrase, "weight": weight})
                raw += weight
                break
    urls = extract_urls(text)
    # squash to [0,1); a message alone never convicts without a URL verdict
    score = 1.0 - 1.0 / (1.0 + raw / 4.0)
    return {"score": round(score, 4), "raw_weight": raw, "hits": hits,
            "urls": urls, "validated": False,
            "note": "lexicon layer, not a validated classifier; calibrate locally"}
