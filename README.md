# Siyaj سياج — Arab brand-impersonation shield

**TAQLID scores how strongly a domain impersonates an Arab brand across
scripts — AUC 0.998 vs 0.744 for plain Levenshtein on 517 generated
impersonations against 19,993 real benign domains.** Self-hosted platform
for banks, wallets, telecoms and government services whose customers are
mass-targeted by fake-brand SMS/WhatsApp phishing. Zero dependencies.

![Live verdicts](docs/screenshots/01-verdicts.png)

## Why

Arab brands have many legitimate Latin spellings (الراجحي = alrajhi /
alrajhy / elrajhi / rajhi). Attackers exploit that ambiguity plus lure
words (`alrajhi-secure`, `login-absher`), homoglyphs (`a1rajhi`,
`rnashreq`) and subdomain parking (`absher.secure-login.xyz`). Generic
typosquat tools assume one canonical spelling and miss most of it.
Group-IB reports Middle East SIM-swap fraud starting exactly this way;
BioCatch 2026 surveys find most UAE/Saudi banking leaders reporting rising
fraud losses, half of Saudi respondents losing >$10M/year.

## Measured results (rerunnable, docs/benchmarks.md)

| Check | Result |
|---|---|
| TAQLID impersonation benchmark (517 attacks / 19,993 Tranco benign) | **AUC 0.998, recall 98.1% @1% FPR** (Levenshtein 0.744/42.7%, Jaro–Winkler 0.767/59.6%) |
| Lexical phishing model, 11,430 labeled URLs | AUC 0.868 → **0.874** after adding TAQLID features |
| Live OpenPhish feed, 300 URLs | engine high 50.0%, high+review 76.3% |
| IDN homograph robustness (82 generated Cyrillic/Greek lookalike attacks, Unicode + punycode forms / 19,993 Tranco benign) | recall @1% FPR **1.2% → 100%** punycode, 75.6% → **100%** Unicode after IDNA decoding + lookalike folding (0.2.0); benign ≥0.75 share unchanged 0.565% |
| URL-form deception (176 generated userinfo / schemeless-userinfo / percent-encoded-path attacks / 20,000 Tranco benign) | recall @0.75 **0% → 100%** userinfo, 13.2% → **100%** percent-encoded path after userinfo scoring + percent-decoding (0.3.0); benign ≥0.75 share unchanged 0.565%; integer/hex/octal/IPv6 IP hosts now detected |
| Registry & request contract (45-case invalid grid + harm cases, generated; 20,000 Tranco benign control) | legacy **33 silently accepted + 12 unnamed crashes, 0 refused by name** → fixed **45/45 refused by field name**; string-`domains` substring whitelist (`bank.com` exempt) closed; added brand live without restart; benign ≥0.75 share unchanged 0.565% (0.4.0) |
| Blocklist enforcement (blocked host through single/batch/message/subdomain/feed doors) | legacy **1.0 / 0.594 / 0.594 / 0.735 / 0.594** (batch, message, subdomain and feed bypassed the analyst block) → fixed **1.0 on every door**; blocked host covers subdomains, never the reverse; export-corrupting hosts refused by name (0.5.0) |
| Message-link coverage (padding + bare-domain grid, generated) | legacy padding 5/20/50 benign links before the impersonation link → **review 0.509** (only first 5 URLs scored), bare forms extracted **2/18**, band parity **5/18**, scan-door bare extraction **1/18** → fixed **high 1.000** at every padding, bare extraction **18/18**, parity **18/18**, scan **18/18**; controls unchanged (0.7.0) |
| Speed | ≈18 ms/URL pure Python, threaded API, batch ≤1,000 |

Honest limits, up front: attack domains in the benchmark are generated
(benign side and labeled corpus are real); the Arabic message layer is a
transparent lexicon, **not** a validated classifier; top false positives
are real same-brand domains in other countries — list *all* official
domains of your brands before production.

![Benchmark](docs/screenshots/02-benchmark.png)

![IDN homograph check — real engine output, PIL rendering](docs/screenshots/04-idn-homograph.png)

![URL-form deception check — real engine output, PIL rendering](docs/screenshots/05-url-form.png)

![Registry contract check — real benchmark output, PIL rendering](docs/screenshots/06-registry-contract.png)

![Blocklist enforcement check — real benchmark output, PIL rendering](docs/screenshots/07-blocklist-enforcement.png)

## The system (not a single tool)

TAQLID engine · 50-brand Arab registry (banks/wallets/telecom/government,
extensible via API) · adapted lexical phishing model · Arabic scam-message
lexicon · SQLite store (brands, verdicts, incidents, expiring blocklist,
audit, job queue) · HTTP API + Arabic RTL analyst console with token auth ·
threat-feed worker · Python SDK · CLI · Arabic customer-warning sheet ·
Docker/compose. Suspect URLs are **never fetched** (ADR 0001).

![Arabic warning sheet](docs/screenshots/03-arabic-warning.png)

## Quick start

```bash
pip install .
siyaj check-url https://alrajhi-secure-verify.xyz/login
siyaj check-url https://alrajhi-secure.xyz/login --sheet   # Arabic warning
siyaj check-message "عميلنا العزيز سيتم إيقاف حسابك، حدّث بياناتك https://alrajhi-secure.xyz"
SIYAJ_TOKEN=change-me siyaj serve --port 8790              # console + API
docker compose up -d                                       # api + worker
```

## CI link-scan gate (0.6.0)

Gate a repository's own links — docs, README, support pages — against
brand impersonation, offline (scanned URLs are never fetched):

```bash
siyaj scan README.md docs --fail-on high          # exit 1 if any link is high
siyaj scan . --format sarif > siyaj.sarif          # GitHub code scanning
```

Or as a GitHub Action in any repo:

```yaml
- uses: sharifalmahmodi/siyaj-shield@v0.7.0
  with:
    paths: "README.md docs"
    fail-on: "high"
    sarif: "siyaj.sarif"
```

Extraction covers Markdown/HTML/bare/Arabic-text URLs; findings report
`file:line`, band, score and impersonated brand. Suppression for quoted
example phishing URLs is explicit and counted — inline `siyaj:allow` on
the line or a host in `--allow-file` — never silent. Measured on a
planted fixture (4/4 high caught, official/benign pass) and on this
repo itself (0 blocking, 75 declared suppressions at 0.7.0 — bare-host
extraction now also surfaces the quoted examples in the benchmark
docs):
`scripts/scan_gate_benchmark.py`, `docs/scan-gate.json`. Declared
limits: regex extraction over text only, no JS rendering, no redirect
following, obfuscated/split URLs missed.

![Scan gate output](docs/screenshots/08-scan-gate.png)

## Message-link coverage (0.7.0)

A scam message must not hide its link. Before 0.7.0, `check-message`
scored only the **first 5** extracted URLs — five benign links (or five
copies of one) before the impersonation link dropped the verdict from
high 1.000 to review 0.509 — and the extractor knew 13 TLDs and one
label, so a bare impersonation host on an Arab ccTLD or a common
phishing gTLD was never extracted, multi-label hosts were truncated,
and trailing punctuation stayed inside the URL. The scan gate extracted
scheme/www forms only, so a bare impersonation domain in a README
passed unseen.

Now extraction is shared by both doors (scheme, www. and bare-host
forms; bare hosts need a known TLD — Arab ccTLDs plus common/suspicious
gTLDs — so filenames and version strings still extract nothing),
duplicates collapse, and every unique embedded URL is scored up to a
cap of 100 full checks; beyond the cap, cheap risk signals (brand-token
presence first) choose which URLs get the full check, the rest are
counted in `urls_unchecked`, and unchecked links floor the band at
review — never a silent low. Measured with pre-registered bars
(`scripts/message_coverage_benchmark.py`, `docs/message-coverage.json`):
padding 5/20/50 and duplicate padding all verdict high 1.000; 18/18
bare forms extracted exactly with 18/18 band parity against direct
check-url (legacy 2/18 and 5/18); scan-door bare extraction 18/18
(legacy 1/18); 150 benign links + impersonation link last still high
with 51 unchecked declared, 150 benign alone review with 50 unchecked.
Declared trade-offs: a legitimate message with more than 100 unique
links floors at review, link-heavy messages cost up to ~0.9 s of full
checks, bare hosts under unlisted TLDs (including Arabic-script TLDs)
are missed unless written with scheme/www, and a bare filename whose
extension is a real gTLD extracts as a host. Headline TAQLID/model
metrics unchanged (declared, not re-run).

![Message coverage check — real benchmark output, PIL rendering](docs/screenshots/09-message-coverage.png)

## TAQLID — the original algorithm

**TAQLID** (تقليد, "imitation"; Transliteration-Aware Quantified Lookalike
Impersonation Distance), designed from scratch by **Sharif Ahmed Mohammed
Musaed AL-MAHMODI** for the Arabic transliteration-ambiguity constraint
combination generic tools do not solve: skeleton folding (homoglyph +
phonetic), lure-token stripping at every intermediate form,
transliteration-variant matching, confusable-pair weighted
Damerau–Levenshtein, and a position term (registrable/subdomain/path),
with absolute official-domain exemption. Formulation, provenance table,
ablations and defense explanation: [docs/algorithms.md](docs/algorithms.md).
AI-assisted implementation, disclosed; design and measurements are the
author's responsibility.

## Docs

[Architecture](docs/architecture.md) · [Algorithms](docs/algorithms.md) ·
[Benchmarks](docs/benchmarks.md) · [Prior art & market](docs/prior-art-and-market.md) ·
[Operations & safety](docs/operations-and-safety.md) ·
[CLI/API](docs/cli-reference.md) · [FAQ](docs/faq.md) ·
[Scorecard](docs/scorecard-and-harsh-judge.md) · ADRs in `docs/adr/`

## Data & licenses

Training corpus pirocheto/phishing-url (CC BY 4.0, not bundled); benign
universe Tranco; live check OpenPhish free feed (terms respected, not
redistributed). Code MIT. No customer data leaves your network: Siyaj is
self-hosted by design.
