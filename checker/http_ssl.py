"""HTTP, SSL/TLS and WordPress-specific checks — v2.0.

HTTP: status, redirect chain, final destination. A redirect to an
unrelated domain (especially a known spam / pharma / gambling domain
pattern) is a classic hacked-site signal — v2 treats a redirect to a
*suspicious* domain as a BLACKLISTED signal, not just suspicious.

SSL: certificate validity, expiry and issuer.

WordPress / malware (v2, deeper): the homepage plus common WP paths
are scanned for hacked indicators — hidden iframes, eval/base64,
shell functions, pharma / casino / porn spam keywords — and
robots.txt / sitemap.xml are fetched and scanned for spam links
pointing at unrelated domains. All probes are read-only GETs of
public URLs; we never log in, never POST, and never modify anything.
Findings are *hints* for a human to follow up, not proof of compromise.
"""
from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .utils import extract_domain, get_logger

USER_AGENT = "NissanXS-BlacklistChecker/2.0 (+https://github.com/nishanxxs69-glitch)"

SUSPICIOUS_REDIRECT_KEYWORDS = (
    "casino", "viagra", "cialis", "pharma", "porn", "sex", "betting",
    "lottery", "crypto-giveaway", "free-money", "xxx", "escort",
)

# Expanded spam vocabulary, grouped for the report.
SPAM_KEYWORD_GROUPS = {
    "pharma": ("viagra", "cialis", "levitra", "tramadol", "oxycodone", "xanax"),
    "casino": ("casino", "online betting", "slot machine", "poker online", "betting odds"),
    "adult": ("porn", "xxx", "escort service", "sex video"),
    "scam": ("crypto-giveaway", "free-money", "double your bitcoin", "elon musk giveaway"),
}

HACKED_CONTENT_PATTERNS = [
    (re.compile(r"eval\s*\(\s*base64_decode", re.I), "eval(base64_decode) — obfuscated PHP", 15),
    (re.compile(r"preg_replace\s*\([^)]*/e", re.I), "preg_replace /e modifier — code execution", 15),
    (re.compile(r"\b(shell_exec|passthru|popen|proc_open|system)\s*\(", re.I),
     "Shell-execution function in served content", 12),
    (re.compile(r"gzinflate\s*\(\s*base64_decode", re.I), "gzinflate(base64_decode) — packed payload", 15),
    (re.compile(r"base64_decode\s*\(\s*['\"][A-Za-z0-9+/=]{100,}", re.I),
     "Long base64_decode blob — possible encoded payload", 10),
    (re.compile(r"<iframe[^>]+src=\"https?://[^\"]+\"[^>]*(width=\"0\"|height=\"0\"|display:\s*none|visibility:\s*hidden)", re.I),
     "Hidden zero-size / invisible iframe", 15),
    (re.compile(r"document\.write\s*\(\s*unescape", re.I), "document.write(unescape) — obfuscated JS", 10),
    (re.compile(r"viagra|cialis|levitra", re.I), "Pharma spam keywords in page content", 10),
    (re.compile(r"casino|online betting", re.I), "Casino / betting keywords in page content", 10),
    (re.compile(r"\bporn\b|xxx\s+videos?", re.I), "Adult spam keywords in page content", 10),
]

WP_PROBES = {
    "wp-login.php reachable": "/wp-login.php",
    "xmlrpc.php reachable": "/xmlrpc.php",
    "wp-admin reachable": "/wp-admin/",
    "readme.html exposed": "/readme.html",
    "wp-config.php exposed": "/wp-config.php",
    "wp-content/uploads listing": "/wp-content/uploads/",
    "sitemap.xml": "/sitemap.xml",
    "robots.txt": "/robots.txt",
}


def _fetch(url: str, timeout: float = 10.0) -> dict:
    """GET a URL, following redirects. Returns status / headers / body."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(300_000).decode("utf-8", "ignore")
            return {"ok": True, "status": resp.status, "final_url": resp.geturl(),
                    "headers": dict(resp.headers.items()), "body": body}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(300_000).decode("utf-8", "ignore")
        except Exception:
            body = ""
        return {"ok": False, "status": exc.code, "final_url": url,
                "headers": dict(exc.headers.items()) if exc.headers else {},
                "body": body, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"ok": False, "status": None, "final_url": url,
                "headers": {}, "body": "", "error": str(exc)}


def scan_body_for_indicators(body: str, where: str) -> list[dict]:
    """Scan a page body for hacked / spam indicators. Returns findings."""
    findings: list[dict] = []
    seen: set[str] = set()
    for pattern, label, weight in HACKED_CONTENT_PATTERNS:
        if pattern.search(body) and label not in seen:
            seen.add(label)
            findings.append({"where": where, "indicator": label, "weight": weight})
    for group, keywords in SPAM_KEYWORD_GROUPS.items():
        hits = sorted({k for k in keywords if k in body.lower()})
        if hits and f"spam:{group}" not in seen:
            seen.add(f"spam:{group}")
            findings.append({"where": where,
                             "indicator": f"Spam keywords ({group}): {', '.join(hits)}",
                             "weight": 10})
    return findings


def _scan_spam_links(body: str, domain: str, where: str) -> list[dict]:
    """Find links in robots.txt / sitemap pointing at unrelated domains."""
    # First-party shorteners / sister domains of the big providers —
    # flagging google.com for linking to goo.gle would be a false positive.
    benign = {"goo.gle", "goo.gl", "g.co"}
    findings: list[dict] = []
    for match in re.finditer(r"https?://([A-Za-z0-9.-]+)", body):
        host = match.group(1).lower()
        host = host[4:] if host.startswith("www.") else host
        if host in benign:
            continue
        if host and host != domain and not host.endswith("." + domain):
            if any(k in host for k in SUSPICIOUS_REDIRECT_KEYWORDS):
                findings.append({"where": where,
                                 "indicator": f"Spam link to suspicious domain: {host}",
                                 "weight": 15})
            else:
                findings.append({"where": where,
                                 "indicator": f"External link to unrelated domain: {host}",
                                 "weight": 3})
    return findings


def check_http(url: str, domain: str, timeout: float = 10.0,
               verbose: bool = False) -> dict:
    """Check HTTP status, redirects, hacked-content indicators, plus
    robots.txt / sitemap.xml spam-link scans."""
    log = get_logger(verbose)
    start = time.perf_counter()
    result = _fetch(url, timeout=timeout)
    findings: list[str] = []
    indicators: list[dict] = []
    final = result.get("final_url", url)
    final_domain = extract_domain(final)
    redirected = bool(final_domain and final_domain != domain
                      and not final_domain.endswith("." + domain))
    suspicious_redirect = False
    if result.get("status") in (403, 404, 500, 502, 503):
        findings.append(f"Site returns HTTP {result['status']} — may be down or blocking probes")
    if result.get("error"):
        findings.append(f"HTTP fetch failed: {result['error']}")
    if redirected:
        findings.append(f"Redirects to a different domain: {final_domain}")
        lowered = final_domain.lower()
        if any(k in lowered for k in SUSPICIOUS_REDIRECT_KEYWORDS):
            findings.append(f"Redirect target looks suspicious (keyword match): {final_domain}")
            suspicious_redirect = True
    body = result.get("body", "")
    indicators.extend(scan_body_for_indicators(body, "homepage"))
    for ind in indicators:
        findings.append(f"Suspicious content indicator: {ind['indicator']} ({ind['where']})")

    # robots.txt + sitemap.xml spam-link scan (cheap, high signal).
    extra: dict[str, list] = {}
    for path, label in (("/robots.txt", "robots.txt"), ("/sitemap.xml", "sitemap.xml")):
        res = _fetch(url.rstrip("/") + path, timeout=timeout)
        if res.get("status") == 200 and res.get("body"):
            spam = _scan_spam_links(res["body"], domain, label)
            extra[label] = spam
            for ind in spam:
                indicators.append(ind)
                findings.append(f"Spam link in {label}: {ind['indicator']}")
        else:
            extra[label] = []
    log.debug("HTTP %s -> %s in %.2fs, %d indicator(s)",
              result.get("status"), final, time.perf_counter() - start, len(indicators))
    return {
        "status": result.get("status"),
        "final_url": final,
        "redirected_to_other_domain": redirected,
        "suspicious_redirect": suspicious_redirect,
        "findings": findings,
        "indicators": indicators,
        "robots_sitemap": extra,
        "error": result.get("error"),
        "elapsed_s": round(time.perf_counter() - start, 3),
    }


def check_ssl(domain: str, timeout: float = 10.0, verbose: bool = False) -> dict:
    """Check the TLS certificate: validity dates, issuer, self-signed."""
    from checker.utils import resolve_ips

    start = time.perf_counter()
    ctx = ssl.create_default_context()
    ips = resolve_ips(domain)
    targets = [(ip, domain) for ip in ips] or [(domain, domain)]
    last_error: Exception | None = None
    cert = None
    for host, sni in targets:
        try:
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    cert = ssock.getpeercert()
            break
        except (socket.gaierror, socket.timeout, ConnectionError, ssl.SSLError, OSError) as exc:
            last_error = exc
            continue
    if cert is None:
        return {"status": "error",
                "reason": f"TLS handshake failed: {last_error} "
                "(direct TLS may be blocked in proxy-only networks)",
                "findings": [],
                "elapsed_s": round(time.perf_counter() - start, 3)}
    findings: list[str] = []
    not_after = cert.get("notAfter")
    expires = None
    days_left = None
    if not_after:
        try:
            expires_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            expires = expires_dt.isoformat()
            days_left = (expires_dt - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append("Certificate has EXPIRED")
            elif days_left < 14:
                findings.append(f"Certificate expires in {days_left} day(s) — renew soon")
        except ValueError:
            pass
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    if issuer.get("organizationName") == subject.get("commonName"):
        findings.append("Certificate appears self-signed")
    return {
        "status": "ok", "expires": expires, "days_left": days_left,
        "issuer": issuer.get("organizationName") or issuer.get("commonName") or "",
        "subject": subject.get("commonName") or "",
        "findings": findings,
        "elapsed_s": round(time.perf_counter() - start, 3),
    }


def _probe_one(args) -> tuple[str, int | None, dict]:
    """One WP probe (worker function). Returns (label, status, fetch)."""
    label, probe_url, timeout = args
    res = _fetch(probe_url, timeout=timeout)
    return label, res.get("status"), res


def check_wordpress(url: str, timeout: float = 10.0, workers: int = 4,
                    verbose: bool = False) -> dict:
    """Read-only WordPress hints — v2 probes run concurrently and the
    homepage + wp-login page bodies are also scanned for indicators."""
    log = get_logger(verbose)
    start = time.perf_counter()
    base = url.rstrip("/")
    jobs = [(label, f"{base}{path}", timeout) for label, path in WP_PROBES.items()]
    hints: list[str] = []
    details: dict[str, int | None] = {}
    indicators: list[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for label, status, res in pool.map(_probe_one, jobs):
            details[label] = status
            if label == "xmlrpc.php reachable" and status == 200:
                hints.append("xmlrpc.php returns 200 — consider disabling it if unused "
                             "(common brute-force / DDoS vector)")
            if label == "readme.html exposed" and status == 200:
                hints.append("readme.html is exposed — reveals the WordPress version; "
                             "remove it after hardening")
            if label == "wp-login.php reachable" and status == 200:
                hints.append("wp-login.php is reachable — ensure 2FA / login limiting is on")
                indicators.extend(scan_body_for_indicators(res.get("body", ""), "wp-login.php"))
            if label == "wp-config.php exposed" and status == 200:
                hints.append("wp-config.php is publicly reachable — CRITICAL, fix immediately")
            if label == "wp-content/uploads listing" and status == 200:
                hints.append("wp-content/uploads/ returns a directory listing — "
                             "disable directory indexing")
    # Scan the homepage body too (already fetched by check_http, refetched
    # cheaply here so this function is usable standalone).
    home = _fetch(base, timeout=timeout)
    if home.get("body"):
        indicators.extend(scan_body_for_indicators(home["body"], "homepage"))
    for ind in indicators:
        hints.append(f"Malware indicator on {ind['where']}: {ind['indicator']}")
    log.debug("WordPress: %d probes in %.2fs, %d indicator(s)",
              len(details), time.perf_counter() - start, len(indicators))
    return {"probes": details, "hints": hints, "indicators": indicators,
            "elapsed_s": round(time.perf_counter() - start, 3)}
