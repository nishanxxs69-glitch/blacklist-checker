# 🛡️ Blacklist Checker — v2.0

**Check any domain or URL for blacklist status — Google Safe Browsing, DNS blacklists, URLhaus, PhishTank, VirusTotal, AbuseIPDB, suspicious redirects, SSL problems and deep WordPress malware hints, in one fast command.**

Built by [Nissan XS](https://github.com/nishanxxs69-glitch) — WordPress malware removal, security hardening, Google blacklist fixes and penetration testing.

> ⚠️ **For authorised security work only.** Use this tool on domains you own or have written permission to test. Do not use it to probe, harass or attack sites you are not authorised to assess.

---

## What's new in v2.0

- **Parallel checks** — DNSBLs, HTTP, SSL, WordPress and threat-intel run concurrently per target, and bulk mode checks many domains at once (`--workers`, default 10). v1 checked everything sequentially.
- **In-run DNS caching** — a domain resolved once is never re-resolved in the same run; DoH retries with exponential backoff and honours HTTP 429.
- **More sources** — URLhaus (no key), PhishTank, VirusTotal and AbuseIPDB (free keys, optional), plus the Google Transparency Report link. Pick sources with `--sources`.
- **Deeper WordPress / malware scan** — homepage + WP paths scanned for `eval(base64_decode)`, shell functions, packed payloads, hidden iframes, pharma / casino / adult / scam keywords; `robots.txt` and `sitemap.xml` scanned for spam links; `wp-config.php` exposure is flagged CRITICAL; a redirect to a *suspicious* domain is now a BLACKLISTED signal.
- **Severity score 0–100** — every result carries a weighted score with the signals that built it, so you can sort and prioritise.
- **HTML reports** — `--format html` generates a clean standalone report with verdict badges and score bars.
- **Per-source timings + total run time** — in terminal, JSON and the summary line.
- **Verbose logging** — `--verbose` shows DEBUG logs on stderr.

## What it checks

| Check | Source | Needs API key? |
|---|---|---|
| Google Safe Browsing threat match | Google Safe Browsing API v4 | Yes (free) — optional |
| Google Transparency Report link | Public lookup page | No (manual confirm) |
| IP blacklists | Spamhaus ZEN, SpamCop, Barracuda, SORBS, Mailspike | No |
| Domain blacklists | SURBL multi, Spamhaus DBL | No |
| Malware URLs | URLhaus (abuse.ch) | No |
| Phishing URLs | PhishTank | Yes (free) — optional |
| Multi-vendor verdict | VirusTotal v3 domain report | Yes (free) — optional |
| IP reputation | AbuseIPDB (per resolved IP, max 2) | Yes (free) — optional |
| HTTP status & redirects | Live fetch — redirect to a suspicious domain = BLACKLISTED | No |
| Hacked-content indicators | `eval(base64_decode)`, shell functions, hidden iframes, pharma/casino/adult/scam keywords | No |
| Spam links | `robots.txt` / `sitemap.xml` scanned for links to unrelated domains | No |
| SSL / TLS certificate | Expiry, issuer, self-signed detection | No |
| WordPress hints (read-only) | `wp-login.php`, `xmlrpc.php`, `wp-admin/`, `readme.html`, `wp-config.php`, uploads listing | No |

## Verdicts & severity score

- **`CLEAN` (score < 20)** — No listing, no suspicious findings.
- **`SUSPICIOUS` (score 20–49)** — No confirmed listing, but something needs attention: a redirect, hacked-content indicators, an expired certificate, or an authoritative check that could not be verified (e.g. no API key).
- **`BLACKLISTED` (score ≥ 50)** — Confirmed listing on a DNSBL, Safe Browsing / URLhaus / PhishTank / VirusTotal, or a redirect to a suspicious domain.

Scoring is weighted: DNSBL hit +40, Safe Browsing match +50, URLhaus/PhishTank +45, VirusTotal malicious +30, AbuseIPDB high confidence +25, suspicious redirect +40, hacked indicator +10–15 each (capped). A verdict is conservative by design: **no API key does not mean clean** — it means the Google check was skipped, and the report says so.

## Install

Python 3.8+ only. No third-party packages are required.

```bash
git clone https://github.com/nishanxxs69-glitch/blacklist-checker.git
cd blacklist-checker
python3 blacklist_checker.py --help
python3 blacklist_checker.py --list-sources
```

## Usage

```bash
# Single domain (concurrent checks, severity score shown)
python3 blacklist_checker.py example.com

# Bulk check — 10 domains at once, total time in the summary
python3 blacklist_checker.py --file domains.txt --workers 10

# HTML report
python3 blacklist_checker.py example.com --format html --output report.html
python3 blacklist_checker.py --file domains.txt --format html --output report.html

# JSON report with per-source details and timings
python3 blacklist_checker.py example.com --json
python3 blacklist_checker.py --file domains.txt --json --output results.json --workers 5

# Only some sources, verbose logging, fast timeout
python3 blacklist_checker.py example.com --sources dnsbl,urlhaus,virustotal -v --timeout 5

# Always include the removal fix guide
python3 blacklist_checker.py example.com --fix-guide

# Skip WordPress hints
python3 blacklist_checker.py example.com --no-wordpress
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | CLEAN |
| `1` | SUSPICIOUS |
| `2` | BLACKLISTED |
| `3` | Usage / input error |

## API keys (all free, all optional)

| Service | Flag | Env var | Get a key |
|---|---|---|---|
| Google Safe Browsing | `--api-key` | `GOOGLE_SAFE_BROWSING_API_KEY` | Google Cloud Console → Safe Browsing API |
| VirusTotal | `--vt-api-key` | `VIRUSTOTAL_API_KEY` | virustotal.com → API key |
| AbuseIPDB | `--abuseipdb-key` | `ABUSEIPDB_API_KEY` | abuseipdb.com → API key |
| PhishTank | `--phishtank-key` | `PHISHTANK_API_KEY` | phishtank.com → API key |

```bash
export GOOGLE_SAFE_BROWSING_API_KEY="YOUR_KEY"
export VIRUSTOTAL_API_KEY="YOUR_VT_KEY"
python3 blacklist_checker.py example.com
```

Without a key each keyed source is skipped (never counted as clean) and the report says so. **Never commit a key** — `.gitignore` already excludes `.env` and key files.

## Sample output

```
================================================================
[!]  https://example.com  —  SUSPICIOUS  (severity 10/100)
================================================================
Domain: example.com   IPs: 93.184.215.14
Checked: 2026-12-11T05:10:00+00:00   Time: 1.8s

Why:
  - Google Safe Browsing could not be verified automatically
    (skipped: No API key provided...) — confirm manually via the
    Transparency Report link

Google Safe Browsing: skipped — No API key provided...
  Manual check: https://transparencyreport.google.com/safe-browsing/search?url=https://example.com
URLhaus: clean — URL not in URLhaus malware database
VirusTotal: skipped — No API key...
DNSBLs checked: 7  Listed on: 0
HTTP: 200  Final URL: https://example.com
SSL: valid, expires 2027-01-13T23:59:59+00:00 (33 days left), issuer: DigiCert Inc
Timings: dnsbl_s 0.9s, http_s 0.6s, ssl_s 0.4s, wordpress_s 0.7s
Summary: 0 clean, 1 suspicious, 0 blacklisted out of 1 checked. Total time: 1.8s (avg 1.8s per target, 10 workers).
```

A blacklisted site also prints the **removal fix guide**: cleanup checklist, Google Search Console reconsideration request, and per-list delist steps.

## Project structure

```
blacklist-checker/
├── blacklist_checker.py   # CLI entry point (concurrent checks + bulk mode)
├── checker/
│   ├── __init__.py
│   ├── utils.py           # URL / DNS helpers, DoH cache + retry/backoff, logger
│   ├── dnsbl.py           # DNSBL (Spamhaus, SURBL, …) — parallel queries
│   ├── safebrowsing.py    # Google Safe Browsing API + public fallback
│   ├── threat_intel.py    # URLhaus, PhishTank, VirusTotal, AbuseIPDB
│   ├── http_ssl.py        # HTTP, SSL/TLS, deep WordPress / malware scan
│   └── report.py          # Severity score, verdict, terminal + JSON + HTML
├── domains.txt            # Sample bulk-check list
├── requirements.txt       # No third-party dependencies
├── LICENSE                # MIT
└── README.md
```

## Performance notes

- Per-target checks run in parallel, so wall time is roughly the *slowest* check, not the sum of all checks.
- Bulk mode (`--file` + `--workers N`) checks N domains at once; DNS answers are cached in-run, so repeated domains/IPs cost nothing extra.
- DoH failures retry with exponential backoff (0.5s → 1s → 2s); HTTP 429 responses are honoured with a capped wait instead of hammering the API.
- If a single source is slow, lower `--timeout` for a fast-fail, or drop that source with `--sources`.

## Limitations

- DNS is resolved via DNS-over-HTTPS (Google, then Cloudflare) so a wildcard / intercepting local resolver cannot cause false listings. Answers in the `198.18.0.0/15` benchmarking range are discarded as synthetic.
- DNSBL results depend on public DNS resolvers and list policies; a miss is not proof of cleanliness. Spamhaus in particular rate-limits queries from large public resolvers — for an authoritative Spamhaus answer, run the tool on a network with its own resolver or use Spamhaus's lookup page.
- In proxy-only networks direct TLS connections may be blocked, in which case the SSL check reports an error rather than a verdict — it never counts as a listing.
- The Transparency Report page is JavaScript-driven and cannot be verified automatically — the tool gives you the link instead of guessing.
- WordPress hints are read-only public probes, not a full malware scan. For a full cleanup, see [Nissan XS](https://github.com/nishanxxs69-glitch) services.

## Services — Nissan XS

- WordPress malware removal
- Security hardening
- Google blacklist fix
- Penetration testing

Found a bug or want a feature? Open an issue on GitHub.

## License

MIT — see [LICENSE](LICENSE).
