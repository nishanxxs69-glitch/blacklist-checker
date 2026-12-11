"""Shared helpers: URL / domain normalisation and DNS resolution.

DNS is resolved via DNS-over-HTTPS (Google, then Cloudflare) first,
with the system resolver as fallback. This matters because some
networks / sandboxes run a wildcard DNS interceptor that answers
``198.18.x.x`` (RFC 2544 benchmarking range) for *every* hostname —
using those answers for DNSBL checks would falsely flag every domain
as blacklisted. Answers in that range are therefore discarded as
synthetic, never treated as a listing or a real IP.

v2.0: in-run DNS caching (DoH + host resolution), retry with
exponential backoff for transient DoH failures, and a shared
``--verbose`` logger so every module logs the same way.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

DOH_ENDPOINTS = [
    "https://dns.google/resolve?name={name}&type=A",
    "https://cloudflare-dns.com/dns-query?name={name}&type=A",
]

# RFC 2544 benchmarking range + other non-routable answers that can
# only come from an intercepting resolver, never from real DNS.
SYNTHETIC_NETWORKS = [
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking / wildcard intercept
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),     # valid only as a DNSBL *answer*, not a host IP
]

# --- v2: in-run caches (single run only; never persisted to disk) ---
_DOH_CACHE: dict[str, list[str] | None] = {}
_RESOLVE_CACHE: dict[str, list[str]] = {}
_CACHE_LOCK = None  # created lazily to avoid import-time threading cost

# Retry policy for transient network failures.
MAX_RETRIES = 3
BACKOFF_BASE = 0.5  # seconds; sleeps 0.5s, 1s, 2s


def get_logger(verbose: bool = False) -> logging.Logger:
    """Shared logger. ``--verbose`` turns on DEBUG, otherwise WARNING."""
    logger = logging.getLogger("blacklist_checker")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.WARNING)
    return logger


def _cache_lock():
    global _CACHE_LOCK
    if _CACHE_LOCK is None:
        import threading
        _CACHE_LOCK = threading.Lock()
    return _CACHE_LOCK


def is_synthetic_ip(ip: str) -> bool:
    """True if an IP can only be a resolver artefact, not a real host."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return True
    return any(addr in net for net in SYNTHETIC_NETWORKS)


def _doh_fetch(url: str, timeout: float, logger: logging.Logger | None = None
               ) -> dict | None:
    """One DoH request with retry + exponential backoff.

    Returns the parsed JSON, or None after all retries are exhausted.
    HTTP 429 (rate limited) is honoured: we wait for Retry-After
    (capped at 5s) once, then give up rather than hammering the resolver.
    """
    log = logger or get_logger()
    for attempt in range(1, MAX_RETRIES + 1):
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    wait = min(float(retry_after), 5.0) if retry_after else 1.0
                except ValueError:
                    wait = 1.0
                log.debug("DoH rate-limited (429), waiting %.1fs (attempt %d/%d)",
                          wait, attempt, MAX_RETRIES)
                if attempt < MAX_RETRIES:
                    time.sleep(wait)
                    continue
                return None
            log.debug("DoH HTTP %s (attempt %d/%d)", exc.code, attempt, MAX_RETRIES)
            return None  # non-transient HTTP error — do not retry
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            log.debug("DoH error %s (attempt %d/%d)", exc, attempt, MAX_RETRIES)
            if attempt < MAX_RETRIES:
                time.sleep(BACKOFF_BASE * (2 ** (attempt - 1)))
                continue
            return None
    return None


def _doh_lookup(hostname: str, timeout: float = 5.0,
                logger: logging.Logger | None = None) -> list[str] | None:
    """Resolve via DNS-over-HTTPS. Returns a list of IPv4 answers,
    an empty list for NXDOMAIN / no answer, or None if DoH failed.

    Results are cached for the run, so a bulk check of the same
    domain (or the same DNSBL query) never re-asks the resolver.
    """
    with _cache_lock():
        if hostname in _DOH_CACHE:
            cached = _DOH_CACHE[hostname]
            return list(cached) if cached is not None else None
    result: list[str] | None = None
    for endpoint in DOH_ENDPOINTS:
        url = endpoint.format(name=quote(hostname))
        data = _doh_fetch(url, timeout=timeout, logger=logger)
        if data is None:
            continue
        if data.get("Status") == 3:  # NXDOMAIN — definitively not listed / not found
            result = []
            break
        answers = [
            a["data"] for a in data.get("Answer", [])
            if a.get("type") == 1 and isinstance(a.get("data"), str)
        ]
        if answers:
            result = answers
            break
        if data.get("Status") == 0:
            result = []  # NOERROR with no A records
            break
        # Any other status: try the next endpoint.
    with _cache_lock():
        _DOH_CACHE[hostname] = list(result) if result is not None else None
    return list(result) if result is not None else None


def normalise_target(raw: str) -> str:
    """Return a URL with a scheme, stripping whitespace and trailing '/'."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("empty target")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw
    return raw.rstrip("/")


def extract_domain(url: str) -> str:
    """Extract the hostname (lower-cased, no port, no www.) from a URL."""
    host = urlparse(url).hostname or ""
    host = host.lower().strip()
    if host.startswith("www."):
        host = host[4:]
    return host


def resolve_ips(domain: str) -> list[str]:
    """Resolve a domain to a de-duplicated list of real IPv4 addresses."""
    with _cache_lock():
        if domain in _RESOLVE_CACHE:
            return list(_RESOLVE_CACHE[domain])
    answers = _doh_lookup(domain)
    if answers is not None:
        ips = [ip for ip in dict.fromkeys(answers) if not is_synthetic_ip(ip)]
    else:
        # Fallback: system resolver, discarding synthetic answers.
        try:
            _info, _aliases, raw_ips = socket.gethostbyname_ex(domain)
        except (socket.gaierror, UnicodeError):
            raw_ips = []
        ips = []
        for ip in raw_ips:
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if ip not in ips and not is_synthetic_ip(ip):
                ips.append(ip)
    with _cache_lock():
        _RESOLVE_CACHE[domain] = list(ips)
    return list(ips)


def reverse_ipv4(ip: str) -> str:
    """Reverse an IPv4 address for DNSBL queries, e.g. 1.2.3.4 -> 4.3.2.1."""
    return ".".join(reversed(ip.split(".")))


def dns_query(hostname: str, timeout: float = 5.0,
              logger: logging.Logger | None = None) -> str | None:
    """Do a DNS A lookup. Return the resolved IP, or None if not listed.

    DNSBL semantics: a hit returns an address (usually 127.0.0.x);
    a miss is NXDOMAIN. DoH is tried first; a synthetic 198.18.x.x
    answer is treated as "no answer", never as a listing.
    """
    answers = _doh_lookup(hostname, timeout=timeout, logger=logger)
    if answers is not None:
        # A DNSBL hit is a 127.0.0.x answer; anything else is not a hit.
        for ip in answers:
            try:
                if ipaddress.IPv4Address(ip) in ipaddress.ip_network("127.0.0.0/8"):
                    return ip
            except ValueError:
                continue
        return None
    # Fallback: system resolver.
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        answer = socket.gethostbyname(hostname)
    except (socket.gaierror, socket.timeout, UnicodeError, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old)
    if is_synthetic_ip(answer):
        # A 127.0.0.x answer is a genuine DNSBL hit — check it before
        # discarding synthetic answers.
        try:
            if ipaddress.IPv4Address(answer) in ipaddress.ip_network("127.0.0.0/8"):
                return answer
        except ValueError:
            pass
        return None
    return answer


def clear_caches() -> None:
    """Clear the in-run DNS caches (mainly useful for tests)."""
    with _cache_lock():
        _DOH_CACHE.clear()
        _RESOLVE_CACHE.clear()
