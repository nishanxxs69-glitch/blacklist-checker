"""DNS-based blacklist (DNSBL) checks — v2.0, parallelised.

Checks the resolved IP of the target against well-known IP DNSBLs and
the domain itself against domain-based lists (SURBL-style). A hit is
strong evidence of a listing; a miss is *not* proof of cleanliness —
lists change constantly, so the verdict always combines several sources.

v2: all DNSBL queries for a target run concurrently in a thread pool
(sequential DNSBL checks were the slowest part of v1), and per-list
timings are recorded so the report can show which list was slow.

Note: Spamhaus and some other lists rate-limit or block queries coming
from large public resolvers (including DNS-over-HTTPS endpoints). A
miss via DoH therefore means "not listed as far as this resolver can
tell" — for an authoritative Spamhaus answer, run the tool on a network
with its own resolver, or use Spamhaus's lookup page / Data Query Service.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from .utils import dns_query, get_logger, resolve_ips, reverse_ipv4

# IP-based lists: (zone, description, what a hit means)
IP_DNSBLS = [
    ("zen.spamhaus.org", "Spamhaus ZEN (SBL+XBL+PBL)", "Listed by Spamhaus"),
    ("bl.spamcop.net", "SpamCop Blocking List", "Listed by SpamCop"),
    ("b.barracudacentral.org", "Barracuda Reputation Block List", "Listed by Barracuda"),
    ("dnsbl.sorbs.net", "SORBS DNSBL", "Listed by SORBS"),
    ("bl.mailspike.net", "Mailspike Block List", "Listed by Mailspike"),
]

# Domain-based lists: (zone, description)
DOMAIN_DNSBLS = [
    ("multi.surbl.org", "SURBL multi (phishing / malware / spam domains)"),
    ("dbl.spamhaus.org", "Spamhaus Domain Block List"),
]

# Spamhaus return codes for ZEN (127.0.0.x) — informational only.
SPAMHAUS_CODES = {
    "127.0.0.2": "SBL — spam source / spam operation",
    "127.0.0.3": "SBL — spam source",
    "127.0.0.4": "XBL — exploited / infected host",
    "127.0.0.5": "XBL — exploited host",
    "127.0.0.6": "XBL — exploited host",
    "127.0.0.7": "XBL — exploited host",
    "127.0.0.10": "PBL — end-user IP, should not send mail directly",
    "127.0.0.11": "PBL — end-user IP",
}

ALL_DNSBL_NAMES = [name for _z, name, _m in IP_DNSBLS] + [name for _z, name in DOMAIN_DNSBLS]


def _query_one(args) -> dict | None:
    """One DNSBL query (worker function). Returns a hit dict or None."""
    query, zone, name, meaning, ip, timeout, verbose = args
    log = get_logger(verbose)
    start = time.perf_counter()
    answer = dns_query(query, timeout=timeout, logger=log)
    elapsed = round(time.perf_counter() - start, 3)
    if answer:
        detail = SPAMHAUS_CODES.get(answer, "") if "spamhaus" in zone else ""
        return {
            "list": name, "zone": zone, "ip": ip, "answer": answer,
            "detail": detail or meaning, "elapsed_s": elapsed,
        }
    return None


def check_dnsbl(domain: str, timeout: float = 5.0, workers: int = 7,
                verbose: bool = False) -> dict:
    """Check IP + domain DNSBLs concurrently. Returns a structured result."""
    log = get_logger(verbose)
    start = time.perf_counter()
    result: dict = {
        "checked": [], "listed": [], "ips": [], "errors": [],
        "elapsed_s": 0.0,
    }
    ips = resolve_ips(domain)
    result["ips"] = ips

    if not ips:
        result["errors"].append(f"Could not resolve {domain} to an IP address")
        result["elapsed_s"] = round(time.perf_counter() - start, 3)
        return result

    jobs = []
    for ip in ips:
        rev = reverse_ipv4(ip)
        for zone, name, meaning in IP_DNSBLS:
            query = f"{rev}.{zone}"
            result["checked"].append({"list": name, "zone": zone, "query": query})
            jobs.append((query, zone, name, meaning, ip, timeout, verbose))
    for zone, name in DOMAIN_DNSBLS:
        query = f"{domain}.{zone}"
        result["checked"].append({"list": name, "zone": zone, "query": query})
        jobs.append((query, zone, name, f"Domain listed by {name}", domain, timeout, verbose))

    # Parallel queries — v1 did these one by one, which was the bottleneck.
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for hit in pool.map(_query_one, jobs):
            if hit:
                result["listed"].append(hit)

    result["elapsed_s"] = round(time.perf_counter() - start, 3)
    log.debug("DNSBL: %d checked, %d listed in %.2fs",
              len(result["checked"]), len(result["listed"]), result["elapsed_s"])
    return result
