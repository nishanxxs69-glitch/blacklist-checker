#!/usr/bin/env python3
"""Nissan XS Blacklist Checker v2.0 — check a domain/URL against blacklists.

v2: concurrent per-target checks (DNSBL / HTTP / SSL / WordPress /
threat-intel in parallel) + concurrent bulk mode (--workers),
in-run DNS caching, more sources (URLhaus, PhishTank, VirusTotal,
AbuseIPDB, Google Transparency Report), deeper WordPress/malware
scanning, severity score 0-100, HTML reports and per-source timings.

Usage:
    python3 blacklist_checker.py example.com
    python3 blacklist_checker.py https://example.com --json --output report.json
    python3 blacklist_checker.py --file domains.txt --workers 10 --output results.json
    python3 blacklist_checker.py example.com --format html --output report.html
    python3 blacklist_checker.py example.com --api-key YOUR_KEY --vt-api-key VT_KEY
    python3 blacklist_checker.py example.com --sources dnsbl,urlhaus,virustotal
    python3 blacklist_checker.py --list-sources
    GOOGLE_SAFE_BROWSING_API_KEY=... python3 blacklist_checker.py example.com

Exit codes: 0 = CLEAN, 1 = SUSPICIOUS, 2 = BLACKLISTED, 3 = usage/error.
Standard library only — no third-party packages required.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# Allow running from the repo root: `python3 blacklist_checker.py ...`
sys.path.insert(0, str(Path(__file__).resolve().parent))

from checker.dnsbl import check_dnsbl
from checker.http_ssl import check_http, check_ssl, check_wordpress
from checker.report import (
    compute_score,
    compute_verdict,
    format_html,
    format_terminal,
    new_result,
)
from checker.safebrowsing import (
    check_safe_browsing_api,
    public_lookup_link,
    resolve_api_key,
)
from checker.threat_intel import (
    AVAILABLE_SOURCES,
    check_threat_intel,
    resolve_abuseipdb_key,
    resolve_phishtank_key,
    resolve_vt_key,
)
from checker.utils import extract_domain, get_logger, normalise_target

EXIT = {"CLEAN": 0, "SUSPICIOUS": 1, "BLACKLISTED": 2}


def check_one(raw: str, api_key: str | None, vt_key: str | None,
              abuse_key: str | None, phish_key: str | None,
              timeout: float, check_wp: bool, workers: int,
              enabled: set[str], verbose: bool) -> dict:
    """Run every check for a single target *in parallel* and return its result."""
    log = get_logger(verbose)
    start = time.perf_counter()
    url = normalise_target(raw)
    domain = extract_domain(url)
    if not domain:
        raise ValueError(f"Could not extract a domain from {raw!r}")
    result = new_result(url, domain)

    # Fast-fail: resolve once up front (cached) so a dead domain fails
    # in ~1 lookup instead of after every check times out.
    from checker.utils import resolve_ips
    ips = resolve_ips(domain)
    if not ips:
        log.debug("%s: could not resolve — fast-failing remaining checks", domain)

    def _sb():
        sb = check_safe_browsing_api(url, api_key, timeout=timeout)
        if sb["status"] == "skipped":
            # Keep the original "no API key" reason; only add the link.
            sb["manual_check_url"] = public_lookup_link(url)["manual_check_url"]
        return sb

    # All independent checks run concurrently; the thread pool is
    # bounded by --workers so a slow source cannot stall the run.
    with ThreadPoolExecutor(max_workers=max(2, workers)) as pool:
        futures = {}
        if "safe_browsing" in enabled:
            futures[pool.submit(_sb)] = "safe_browsing"
        if "dnsbl" in enabled:
            futures[pool.submit(check_dnsbl, domain, timeout, max(1, workers), verbose)] = "dnsbl"
        if "http" in enabled:
            futures[pool.submit(check_http, url, domain, timeout, verbose)] = "http"
        if "ssl" in enabled:
            futures[pool.submit(check_ssl, domain, timeout, verbose)] = "ssl"
        if check_wp and "wordpress" in enabled:
            futures[pool.submit(check_wordpress, url, timeout, max(1, min(4, workers)), verbose)] = "wordpress"
        intel_enabled = enabled & {"urlhaus", "phishtank", "virustotal", "abuseipdb"}
        if intel_enabled:
            futures[pool.submit(check_threat_intel, url, domain, ips, vt_key,
                                abuse_key, phish_key, timeout, intel_enabled, verbose)] = "threat_intel"
        for fut in as_completed(futures):
            key = futures[fut]
            try:
                result[key] = fut.result()
            except Exception as exc:  # noqa: BLE001 — one failed check must not kill the run
                log.debug("Check %s failed for %s: %s", key, domain, exc)
                result[key] = {"status": "error", "reason": str(exc)} if key in (
                    "safe_browsing", "ssl") else {"error": str(exc)}
    if not check_wp:
        result["wordpress"] = {"probes": {}, "hints": [], "indicators": []}
    if "threat_intel" not in result or not result.get("threat_intel"):
        result["threat_intel"] = {"sources": []}

    # Per-source timings (v2 JSON includes these).
    result["timings"] = {
        "dnsbl_s": (result.get("dnsbl") or {}).get("elapsed_s", 0),
        "http_s": (result.get("http") or {}).get("elapsed_s", 0),
        "ssl_s": (result.get("ssl") or {}).get("elapsed_s", 0),
        "wordpress_s": (result.get("wordpress") or {}).get("elapsed_s", 0),
    }
    score, _signals = compute_score(result)
    result["score"] = score
    verdict, reasons = compute_verdict(result)
    result["verdict"] = verdict
    result["reasons"] = reasons
    result["elapsed_s"] = round(time.perf_counter() - start, 3)
    return result


def load_targets(args: argparse.Namespace) -> list[str]:
    """Collect targets from --file and/or positional arguments."""
    targets: list[str] = []
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise FileNotFoundError(f"Input file not found: {args.file}")
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    targets.extend(args.targets or [])
    if not targets:
        raise ValueError("No target given. Pass a domain/URL or --file domains.txt")
    seen: set[str] = set()
    unique: list[str] = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            unique.append(t)
    return unique


def parse_sources(value: str | None) -> set[str]:
    """Parse --sources: comma-separated names, or 'all' (default)."""
    if not value or value.strip().lower() == "all":
        return set(AVAILABLE_SOURCES)
    chosen = {s.strip().lower() for s in value.split(",") if s.strip()}
    unknown = chosen - set(AVAILABLE_SOURCES)
    if unknown:
        raise ValueError(f"Unknown source(s): {', '.join(sorted(unknown))}. "
                         f"Available: {', '.join(AVAILABLE_SOURCES)}")
    return chosen


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blacklist_checker.py",
        description="Check a domain/URL for blacklist status across "
        "Google Safe Browsing, DNSBLs, URLhaus, VirusTotal, HTTP/SSL "
        "and WordPress hints — concurrently, with a severity score.",
        epilog="For authorised security work only. See README.md and LICENSE.",
    )
    parser.add_argument("targets", nargs="*", help="Domain or URL to check "
                        "(e.g. example.com or https://example.com)")
    parser.add_argument("-f", "--file", metavar="FILE",
                        help="File with one domain/URL per line (bulk check)")
    parser.add_argument("--api-key", metavar="KEY", default=None,
                        help="Google Safe Browsing API key (or set "
                        "GOOGLE_SAFE_BROWSING_API_KEY)")
    parser.add_argument("--vt-api-key", metavar="KEY", default=None,
                        help="VirusTotal API key (or set VIRUSTOTAL_API_KEY)")
    parser.add_argument("--abuseipdb-key", metavar="KEY", default=None,
                        help="AbuseIPDB API key (or set ABUSEIPDB_API_KEY)")
    parser.add_argument("--phishtank-key", metavar="KEY", default=None,
                        help="PhishTank API key (or set PHISHTANK_API_KEY)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Per-request timeout in seconds (default 10)")
    parser.add_argument("--workers", type=int, default=10,
                        help="Concurrency: parallel checks per target and "
                        "parallel targets in bulk mode (default 10)")
    parser.add_argument("--sources", metavar="LIST", default="all",
                        help="Comma-separated sources to enable, or 'all' "
                        f"(default). Available: {', '.join(AVAILABLE_SOURCES)}")
    parser.add_argument("--list-sources", action="store_true",
                        help="List all available check sources and exit")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON (same as --format json)")
    parser.add_argument("--format", choices=["terminal", "json", "html"],
                        default="terminal",
                        help="Output format: terminal (default), json, or html")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="Write results to this file (JSON/HTML/text "
                        "according to --format)")
    parser.add_argument("--no-wordpress", action="store_true",
                        help="Skip the WordPress endpoint hints")
    parser.add_argument("--fix-guide", action="store_true",
                        help="Always include the blacklist-removal fix guide")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose logging (DEBUG to stderr)")
    parser.add_argument("--version", action="version", version="%(prog)s 2.0.0")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log = get_logger(args.verbose)
    if args.list_sources:
        print("Available sources:")
        for name in AVAILABLE_SOURCES:
            print(f"  - {name}")
        return 0
    try:
        targets = load_targets(args)
        enabled = parse_sources(args.sources)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    if args.workers < 1:
        print("Error: --workers must be >= 1", file=sys.stderr)
        return 3

    fmt = "json" if args.json else args.format
    api_key = resolve_api_key(args.api_key)
    vt_key = resolve_vt_key(args.vt_api_key)
    abuse_key = resolve_abuseipdb_key(args.abuseipdb_key)
    phish_key = resolve_phishtank_key(args.phishtank_key)
    if not api_key:
        print("Note: no Google Safe Browsing API key — that check will be "
              "skipped and the verdict will be SUSPICIOUS at worst on "
              "that ground alone. See README for setup.", file=sys.stderr)

    run_start = time.perf_counter()
    results: list[dict] = []
    worst = 0

    def _run_one(target: str) -> dict | None:
        try:
            return check_one(target, api_key, vt_key, abuse_key, phish_key,
                             args.timeout, check_wp=not args.no_wordpress,
                             workers=args.workers, enabled=enabled,
                             verbose=args.verbose)
        except ValueError as exc:
            print(f"Error checking {target!r}: {exc}", file=sys.stderr)
            return None

    if len(targets) > 1 and args.workers > 1:
        # Bulk mode: check many domains concurrently, keep input order.
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = {pool.submit(_run_one, t): t for t in targets}
            ordered = {}
            for fut in as_completed(futs):
                res = fut.result()
                if res is not None:
                    ordered[futs[fut]] = res
            results = [ordered[t] for t in targets if t in ordered]
            worst = max((EXIT[r["verdict"]] for r in results), default=3)
    else:
        for target in targets:
            result = _run_one(target)
            if result is None:
                worst = max(worst, 3)
                continue
            results.append(result)
            worst = max(worst, EXIT[result["verdict"]])

    total_s = round(time.perf_counter() - run_start, 3)
    log.debug("Run finished: %d target(s) in %.2fs", len(results), total_s)

    if fmt == "json":
        payload = results[0] if len(results) == 1 else results
        text = json.dumps(payload, indent=2, default=str)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Wrote JSON report to {args.output}")
        else:
            print(text)
    elif fmt == "html":
        text = format_html(results)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Wrote HTML report to {args.output}")
        else:
            print(text)
    else:
        for result in results:
            print(format_terminal(result, show_fix_guide=args.fix_guide))
            print()
        if args.output:
            Path(args.output).write_text(
                "\n\n".join(format_terminal(r, show_fix_guide=args.fix_guide)
                            for r in results),
                encoding="utf-8",
            )
            print(f"Wrote report to {args.output}")

    counts = {v: sum(1 for r in results if r["verdict"] == v)
              for v in ("CLEAN", "SUSPICIOUS", "BLACKLISTED")}
    avg = round(total_s / max(len(results), 1), 2)
    print(f"Summary: {counts['CLEAN']} clean, {counts['SUSPICIOUS']} "
          f"suspicious, {counts['BLACKLISTED']} blacklisted "
          f"out of {len(results)} checked. "
          f"Total time: {total_s}s (avg {avg}s per target, "
          f"{args.workers} workers).")
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
