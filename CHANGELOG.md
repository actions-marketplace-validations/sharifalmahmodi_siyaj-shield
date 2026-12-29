# Changelog

## 0.7.0 — 2026-12-29
- Message-link coverage: a scam message can no longer hide its link.
  Before, `check-message` scored only the first 5 extracted URLs —
  padding with 5/20/50 unique benign links, or 5 copies of one benign
  link, before the impersonation link dropped the verdict from high
  1.000 to review 0.509 — and the message extractor knew 13 TLDs and
  one label, so bare impersonation hosts on Arab ccTLDs
  (.ye/.jo/.qa/.kw/.ma/.dz/.lb) and common phishing gTLDs
  (.app/.live/.cc/.me/.io) extracted nothing and were never scored,
  multi-label hosts were truncated (`alrajhi-secure.gov.sa` →
  `gov.sa`, review instead of high), and trailing punctuation stayed
  inside the URL. The scan gate extracted scheme/www only (bare
  extraction 1/18), so a bare impersonation domain in a README passed
  unseen. Now one shared extractor (scheme/www/bare-host; bare hosts
  need a known TLD, so filenames/version strings still extract
  nothing) serves both doors, duplicates collapse, and every unique
  embedded URL is scored up to 100 full checks; beyond the cap, cheap
  risk signals (brand-token presence first) prioritise, the remainder
  is counted in the new `urls_unchecked` field (with `urls_checked` /
  `urls_duplicates`), and unchecked links floor the band at review.
  Pre-registered benchmark (`scripts/message_coverage_benchmark.py`,
  `docs/message-coverage.json`): padding and duplicate padding high
  1.000 at every size; bare forms 18/18 extracted exactly, 18/18 band
  parity vs direct check-url (legacy 2/18, 5/18); scan-door bare
  extraction 18/18 (legacy 1/18); 150 benign + impersonation last high
  with 51 unchecked declared (~0.9 s), 150 benign alone review with 50
  unchecked; controls (filenames, benign Arabic, official/benign bare
  links) unchanged. Declared breaking/trade-offs: messages with >100
  unique links floor at review even when benign, link-heavy messages
  cost up to ~0.9 s, `url_verdicts` can now hold up to 100 entries,
  bare hosts under unlisted/Arabic-script TLDs are missed without
  scheme/www, bare filenames with real-gTLD extensions extract as
  hosts, and the scan gate now reports bare domains in docs (quoted
  examples need the existing counted suppression; this repo's
  `.siyaj-allow` grew accordingly). Headline TAQLID/model metrics
  unchanged (declared, not re-run). 3 new tests (55 total).

## 0.6.0 — 2026-12-27
- CI link-scan gate (distribution door): `siyaj scan <paths...>` extracts
  URLs from Markdown/HTML/bare/Arabic text, scores each with the same
  engine, reports `file:line` + band/score/brand, and exits 1 when any
  unsuppressed finding reaches `--fail-on` (default high), 0 clean, 3
  contract refusal by name. `--format sarif` emits SARIF 2.1.0 for
  GitHub code scanning; `--format json` is machine-readable. Suppression
  is explicit and counted (inline `siyaj:allow`, `--allow-file` host
  list) so security docs can quote example phishing URLs. Composite
  `action.yml` (`uses: sharifalmahmodi/siyaj-shield@v0.6.0`) and this
  repo's CI now self-scans README/docs/examples through that action.
  Before (0.5.0, measured live): `check-url` on a high URL exited 0, no
  scan subcommand, no action — Siyaj could not gate anything. Benchmark
  (`scripts/scan_gate_benchmark.py`, `docs/scan-gate.json`): planted
  fixture 4/4 high blocking (3 impersonation + localhost), 1 declared
  suppression, official/benign pass; self-scan 20 files/16 URLs, 0
  blocking, 13 declared suppressions, ~0.12s. Declared limits: regex
  text extraction, no JS/redirects/fetching. Headline TAQLID/model
  metrics unchanged (declared, not re-run). 5 new tests (52 total).

## 0.5.0 — 2026-12-26
- Blocklist enforcement consistency: an analyst-blocked host now stays
  blocked through every door. Before, only `POST /api/check/url` applied
  the blocklist — the same blocked host scored 0.5938 via batch and via
  a message-embedded URL, 0.735 as a subdomain (`login.` prefix escaped
  the exact-host match), and 0.5938 through feed ingestion. Now one
  `apply_blocklist` path serves single/batch/message/feed/CLI `--db`,
  blocking a host covers its subdomains (never the reverse: a blocked
  subdomain does not block parent or siblings; IP hosts match exactly;
  suffix candidates need ≥2 labels so a block cannot widen to a TLD),
  and an explicit analyst block wins over official-domain exemption
  (declared — a compromised official host must be blockable; `official`
  stays visible). Batch remains stateless (no verdict/incident rows,
  declared) with identical enforcement. `parse_block`/`Store.block`
  refuse hosts that corrupt hosts/RPZ exports (`evil#.com`, `evil;.com`,
  `-evil.com`, single-label) by field name; Unicode IDN hosts are
  IDNA-canonicalized so Unicode and `xn--` forms match; the label
  pattern no longer forbids interior hyphens (hyphenated official and
  blocked hosts were refused before). Pre-registered benchmark
  (`scripts/blocklist_benchmark.py`, `docs/blocklist-enforcement.json`):
  legacy doors 1.0/0.5938/0.5938/0.735/0.5938 → fixed 1.0 on every door,
  5/5 invalid hosts refused, benign control unchanged, official control
  0.0 until explicitly blocked. Headline TAQLID/model metrics unchanged
  (declared, not re-run). 4 new tests (47 total).

## 0.4.0 — 2026-12-25
- Registry & request contract: every input door (API, CLI, SDK, store,
  worker) now validates and refuses by field name instead of coercing,
  storing verbatim, or crashing unnamed. Brand payloads are normalized
  (uppercase/trailing-dot official domains accepted and normalized;
  scheme/path/port/wildcard domains, string-instead-of-list
  domains/tokens/variants, empty lists, duplicate brand names and
  duplicate official domains refused). Before, a string `domains` turned
  the official exemption into a substring test (`bank.com` exempt under
  `"arabbank.com"`), string `tokens` crashed every later score, and a
  brand added via `POST /api/brands` never reached the running engine —
  now it is live immediately without restart, correctly attributed, with
  its official domain exempt. Batch `urls` as a string (30 per-character
  verdicts before), >1,000 batches (silent truncation before), invalid
  JSON, unknown/typo keys, non-enum incident status and malformed
  authorities (invalid port / broken IPv6) are refused by name
  (HTTP 400 with `field`, CLI exit 3). One malformed feed line is counted
  as `skipped_malformed` instead of killing ingestion; feed jobs fail by
  name instead of sticking in `running`. Blocklist matching normalizes
  case/trailing dot. Token-skeleton cache is content-keyed, not
  `id()`-keyed. Pre-registered benchmark
  (`scripts/registry_contract_benchmark.py`,
  `docs/registry-contract.json`): 45-case invalid grid, legacy 33
  silently accepted + 12 unnamed crashes + 0 refused by name, fixed
  45/45 refused by name; control verdicts byte-identical to 0.3.0,
  benign ≥0.75 share unchanged 0.565% (20,000 Tranco), 50/50 official
  exempt. Bar B3 did not trip as written (legacy TAQLID 0.6645, not
  <0.45 — declared in docs). 8 new tests (43 total).

## 0.3.0 — 2026-12-24
- URL-form deception: brand in URL userinfo
  (`https://arabbank.com@evil.example/login`, schemeless form, or brand
  token as userinfo password) now scores 0.95/0.90 with
  `position="userinfo"` instead of ~0.42 against the wrong brand;
  schemeless authorities parse the way a browser would. Path brand
  matching percent-decodes (twice) first, so `%61rabbank` scores like
  `arabbank`; the path/userinfo token-length floor uses the raw token
  length (skeleton-folded `tabby`/`touch` were silently excluded).
  `has_ip_host` now also detects integer/hex/octal/short/IPv6 IP hosts.
  Pre-registered benchmark (`scripts/url_form_benchmark.py`,
  `docs/url-form.json`): 176 generated attacks, recall @0.75 from
  0%/0%/82%/13.2% to 100% in all four families; benign ≥0.75 share
  unchanged at 0.565% (20,000 Tranco hosts); all 50 official domains
  stay exempt. 6 new tests (35 total).

## 0.2.0 — 2026-12-23
- IDN homograph robustness: punycode (xn--) labels are IDNA-decoded before
  scoring and Cyrillic/Greek/Armenian lookalikes fold to Latin in the
  TAQLID skeleton, so Unicode and punycode forms of the same impersonation
  score identically. Pre-registered benchmark
  (`scripts/idn_benchmark.py`, `docs/idn-robustness.json`): recall @1% FPR
  on 82 generated lookalike attacks vs 19,993 Tranco benign rose from
  75.6% (Unicode) / 1.2% (punycode) to 100% / 100%; benign ≥0.75 share
  unchanged (0.565%). 5 new tests (29 total).

## 0.1.0 — 2026-12-20
- First release: TAQLID cross-script impersonation scoring (50-brand Arab
  registry), adapted lexical phishing model with TAQLID features, Arabic
  scam-message lexicon layer, SQLite store (brands/verdicts/incidents/
  blocklist/audit/jobs), HTTP API + Arabic RTL analyst console with token
  auth, feed-ingestion worker, Python SDK, CLI, Arabic warning sheet,
  Docker/compose, benchmarks and ADRs.
- Measured: TAQLID AUC 0.989 on impersonation benchmark vs 0.744 plain
  Levenshtein; lexical model AUC 0.868 → 0.874 with TAQLID features.
