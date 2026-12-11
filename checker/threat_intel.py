"""Threat-intelligence sources beyond DNSBLs — v2.0.

Sources (all optional / gracefully skipped on error or rate limit):
- URLhaus (abuse.ch) — no key needed, POST the URL, ``threat`` field.
- PhishTank — needs a free API key; without one we return the manual
  check link instead of guessing.
- VirusTotal v3 — needs a free API key; domain report, malicious /
  suspicious vendor counts from ``last_analysis_stats``.
- AbuseIPDB — needs a free API key; reputation score per resolved IP.
- Google Transparency Report — public manual-check link (the page is
  JavaScript-driven, so it is never auto-verified).

Every source returns ``status`` in
clean / listed / suspicious / skipped / error, a human ``detail``,
and ``elapsed_s``. A 429 is reported as a rate-limit error and is
never retried aggressively — one wait for Retry-After, capped at 5s.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .utils import get_logger

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"
PHISHTANK_API = "https://checkurl.phishtank.com/checkurl/"
VT_DOMAIN_API = "https://www.virustotal.com/api/v3/domains/{domain}"
ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2/check"

TRANSPARENCY_URL = (
    "https://transparencyreport.google.com/safe-browsing/search?url={url}"
)

AVAILABLE_SOURCES = [
    "safe_browsing", "dnsbl", "urlhaus", "phishtank",
    "virustotal", "abuseipdb", "http", "ssl", "wordpress",
]


def _post_json(url: str, payload: dict, headers: dict | None = None,
               timeout: float = 10.0, logger=None) -> tuple[dict | None, str | None]:
    """POST JSON, return (data, error). Handles 429 with one capped wait."""
    log = logger or get_logger()
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}"), None
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            try:
                wait = min(float(retry_after), 5.0) if retry_after else 2.0
            except ValueError:
                wait = 2.0
            log.debug("Rate-limited (429) by %s, waiting %.1fs", url, wait)
            time.sleep(wait)
            return None, f"Rate-limited (HTTP 429) by {url} — try again shortly"
        return None, f"HTTP {exc.code} from {url}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return None, f"Network error calling {url}: {exc}"


def _get_json(url: str, headers: dict | None = None, timeout: float = 10.0,
              logger=None) -> tuple[dict | None, str | None]:
    log = logger or get_logger()
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}"), None
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            return None, f"Rate-limited (HTTP 429) by {url} — try again shortly"
        if exc.code == 404:
            return None, "Not found in this database (no record)"
        return None, f"HTTP {exc.code} from {url}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return None, f"Network error calling {url}: {exc}"


def check_urlhaus(url: str, timeout: float = 10.0, verbose: bool = False) -> dict:
    """URLhaus: malware-URL database (abuse.ch), no key required."""
    log = get_logger(verbose)
    start = time.perf_counter()
    base = {"source": "URLhaus", "status": "error", "detail": "", "elapsed_s": 0.0}
    data, err = _post_json(URLHAUS_API, {"url": url}, timeout=timeout, logger=log)
    if err:
        base.update(status="error", detail=err)
    elif not data:
        base.update(status="error", detail="Empty response from URLhaus")
    elif data.get("query_status") == "no_results":
        base.update(status="clean", detail="URL not in URLhaus malware database")
    elif data.get("query_status") == "ok":
        threat = data.get("threat") or "malware"
        base.update(status="listed",
                    detail=f"Listed in URLhaus as {threat} "
                           f"(tags: {', '.join(data.get('tags') or []) or 'none'})",
                    threat=threat, urlhaus_id=data.get("id"))
    else:
        base.update(status="error",
                    detail=f"URLhaus query_status: {data.get('query_status')}")
    base["elapsed_s"] = round(time.perf_counter() - start, 3)
    return base


def check_phishtank(url: str, api_key: str | None = None,
                    timeout: float = 10.0, verbose: bool = False) -> dict:
    """PhishTank: phishing-URL database. Needs a free API key."""
    start = time.perf_counter()
    base = {"source": "PhishTank", "status": "skipped", "detail": "", "elapsed_s": 0.0,
            "manual_check_url": "https://phishtank.com/"}
    if not api_key:
        base["detail"] = ("No API key — get a free key at phishtank.com and "
                          "pass --phishtank-key or set PHISHTANK_API_KEY.")
        base["elapsed_s"] = round(time.perf_counter() - start, 3)
        return base
    # PhishTank expects form-encoded POST.
    body = urllib.parse.urlencode(
        {"url": url, "format": "json", "app_key": api_key}).encode()
    req = urllib.request.Request(PHISHTANK_API, data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
    except Exception as exc:  # noqa: BLE001 — report any fetch failure, don't crash
        base.update(status="error", detail=f"PhishTank request failed: {exc}")
        base["elapsed_s"] = round(time.perf_counter() - start, 3)
        return base
    result = (data.get("results") or {})
    if result.get("in_database"):
        if result.get("valid"):
            base.update(status="listed",
                        detail=f"PhishTank: verified phishing URL "
                               f"(verified {result.get('verified_at') or 'n/a'})")
        else:
            base.update(status="suspicious",
                        detail="PhishTank: in database but not verified as phishing")
    else:
        base.update(status="clean", detail="URL not in PhishTank database")
    base["elapsed_s"] = round(time.perf_counter() - start, 3)
    return base


def check_virustotal_domain(domain: str, api_key: str | None = None,
                            timeout: float = 10.0, verbose: bool = False) -> dict:
    """VirusTotal v3 domain report. Needs a free API key."""
    start = time.perf_counter()
    base = {"source": "VirusTotal", "status": "skipped", "detail": "", "elapsed_s": 0.0}
    if not api_key:
        base["detail"] = ("No API key — get a free key at virustotal.com and "
                          "pass --vt-api-key or set VIRUSTOTAL_API_KEY.")
        base["elapsed_s"] = round(time.perf_counter() - start, 3)
        return base
    data, err = _get_json(VT_DOMAIN_API.format(domain=domain),
                          headers={"x-apikey": api_key}, timeout=timeout)
    if err:
        base.update(status="error", detail=err)
    else:
        stats = ((data.get("data") or {}).get("attributes") or {}).get(
            "last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        base.update(stats=stats, malicious=malicious, suspicious=suspicious)
        if malicious:
            base.update(status="listed",
                        detail=f"VirusTotal: {malicious} vendor(s) flag this "
                               f"domain as malicious, {suspicious} suspicious "
                               f"({harmless} harmless)")
        elif suspicious:
            base.update(status="suspicious",
                        detail=f"VirusTotal: {suspicious} vendor(s) suspicious, "
                               f"0 malicious ({harmless} harmless)")
        else:
            base.update(status="clean",
                        detail=f"VirusTotal: 0 malicious / 0 suspicious "
                               f"({harmless} harmless)")
    base["elapsed_s"] = round(time.perf_counter() - start, 3)
    return base


def check_abuseipdb(ip: str, api_key: str | None = None,
                    timeout: float = 10.0, verbose: bool = False) -> dict:
    """AbuseIPDB reputation for one IP. Needs a free API key."""
    start = time.perf_counter()
    base = {"source": "AbuseIPDB", "status": "skipped", "detail": "",
            "ip": ip, "elapsed_s": 0.0}
    if not api_key:
        base["detail"] = ("No API key — get a free key at abuseipdb.com and "
                          "pass --abuseipdb-key or set ABUSEIPDB_API_KEY.")
        base["elapsed_s"] = round(time.perf_counter() - start, 3)
        return base
    url = f"{ABUSEIPDB_API}?ipAddress={ip}&maxAgeInDays=90&verbose"
    data, err = _get_json(url, headers={"Key": api_key, "Accept": "application/json"},
                          timeout=timeout)
    if err:
        base.update(status="error", detail=err)
    else:
        info = (data.get("data") or {})
        score = int(info.get("abuseConfidenceScore") or 0)
        reports = int(info.get("totalReports") or 0)
        base.update(abuse_score=score, total_reports=reports,
                    country=info.get("countryCode"))
        if score >= 75:
            base.update(status="listed",
                        detail=f"AbuseIPDB: confidence {score}/100, {reports} report(s)")
        elif score >= 25:
            base.update(status="suspicious",
                        detail=f"AbuseIPDB: confidence {score}/100, {reports} report(s)")
        else:
            base.update(status="clean",
                        detail=f"AbuseIPDB: confidence {score}/100, {reports} report(s)")
    base["elapsed_s"] = round(time.perf_counter() - start, 3)
    return base


def transparency_link(url: str) -> dict:
    """Google Transparency Report manual-check link (public, no key)."""
    return {
        "source": "Google Transparency Report",
        "status": "inconclusive",
        "detail": "Public page is JavaScript-driven — open the link manually to confirm.",
        "manual_check_url": TRANSPARENCY_URL.format(url=urllib.parse.quote(url, safe="")),
        "elapsed_s": 0.0,
    }


def resolve_vt_key(cli_key: str | None) -> str | None:
    return cli_key or os.environ.get("VIRUSTOTAL_API_KEY") or None


def resolve_abuseipdb_key(cli_key: str | None) -> str | None:
    return cli_key or os.environ.get("ABUSEIPDB_API_KEY") or None


def resolve_phishtank_key(cli_key: str | None) -> str | None:
    return cli_key or os.environ.get("PHISHTANK_API_KEY") or None


def check_threat_intel(url: str, domain: str, ips: list[str],
                       vt_key: str | None = None, abuse_key: str | None = None,
                       phish_key: str | None = None, timeout: float = 10.0,
                       enabled: set[str] | None = None,
                       verbose: bool = False) -> dict:
    """Run the enabled threat-intel sources (URLhaus / PhishTank /
    VirusTotal / AbuseIPDB) and return per-source details.

    Sources run sequentially here — each is one HTTP call and they are
    already run in parallel with DNSBL/HTTP/SSL by the CLI. ``enabled``
    is a set of source names; None means all.
    """
    enabled = enabled or set(AVAILABLE_SOURCES)
    results: list[dict] = []
    if "urlhaus" in enabled:
        results.append(check_urlhaus(url, timeout=timeout, verbose=verbose))
    if "phishtank" in enabled:
        results.append(check_phishtank(url, api_key=phish_key,
                                       timeout=timeout, verbose=verbose))
    if "virustotal" in enabled:
        results.append(check_virustotal_domain(domain, api_key=vt_key,
                                               timeout=timeout, verbose=verbose))
    if "abuseipdb" in enabled:
        for ip in ips[:2]:  # at most 2 IPs — AbuseIPDB free tier is rate-limited
            results.append(check_abuseipdb(ip, api_key=abuse_key,
                                           timeout=timeout, verbose=verbose))
    # Transparency Report link is always included — it costs nothing.
    results.append(transparency_link(url))
    return {"sources": results}
