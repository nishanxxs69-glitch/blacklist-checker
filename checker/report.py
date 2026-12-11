"""Verdict logic, severity score, terminal / JSON / HTML reports — v2.0.

Severity score 0–100 (higher = worse), built from weighted signals:
- DNSBL hit +40 (capped contribution), Safe Browsing match +50,
  URLhaus / PhishTank listing +45, VirusTotal malicious +30,
  AbuseIPDB high confidence +25, redirect to a *suspicious* domain +40,
  redirect to any unrelated domain +15, hacked-content indicator +10–15
  each (capped), expired cert +15, self-signed +10, WP critical hint +15.

Verdict rules (conservative — we never call a site CLEAN on weak evidence):
- BLACKLISTED: score >= 50, or a DNSBL hit, Safe Browsing / URLhaus /
  PhishTank / VirusTotal-malicious listing, or a redirect to a
  suspicious domain.
- SUSPICIOUS: score >= 20, or a redirect to another domain, hacked
  indicators, expired/self-signed cert, HTTP errors, or an authoritative
  check that could not run at all (no API key).
- CLEAN: score < 20 with no listing and no unverifiable authoritative
  check outstanding.

The fix guide is included in every report so a site owner who *is*
listed knows the next steps without searching elsewhere.
"""
from __future__ import annotations

import html as html_lib
import json
from datetime import datetime, timezone

FIX_GUIDE = """\
HOW TO GET REMOVED FROM A BLACKLIST (OWNER CHECKLIST)
1. Clean the site first — do NOT request removal before cleanup.
   - Scan with a malware scanner; remove injected files, backdoors and
     unknown admin users. Restore clean files from a known-good backup.
   - Check .htaccess / index.php for hidden redirects; check wp-options
     (siteurl/home) for unexpected values.
   - Update WordPress, themes and plugins; remove unused ones.
   - Reset all passwords (admin, FTP/SFTP, database, hosting panel)
     and rotate secret keys in wp-config.php.
2. Verify in Google Search Console (search.google.com/search-console).
   - Security & Manual Actions > Security issues — confirm what Google saw.
   - After cleanup, click "Request a Review".
3. Check the listing source directly:
   - Spamhaus: check at spamhaus.org/lookup/ and follow its delist process.
   - URLhaus: abuse.ch — request removal after cleanup.
   - PhishTank / VirusTotal: use each service's dispute process.
   - Other DNSBLs: use each list's own lookup/delist page; most auto-delist
     once the abuse stops, usually within 24–72 hours.
4. Re-run this checker after cleanup to confirm the listing is gone.
   A re-check that still shows a listing usually means the infection
   is still present — do not just request removal again.
5. Harden afterwards: WAF, login limiting / 2FA, disable xmlrpc.php if
   unused, file-integrity monitoring, daily backups.
"""


def compute_score(result: dict) -> tuple[int, list[str]]:
    """Return (severity score 0–100, weighted signal descriptions)."""
    score = 0
    signals: list[str] = []

    def add(points: int, text: str) -> None:
        nonlocal score
        score += points
        signals.append(f"+{points} — {text}")

    dnsbl = result.get("dnsbl") or {}
    if dnsbl.get("listed"):
        names = ", ".join(sorted({h["list"] for h in dnsbl["listed"]}))
        add(40, f"Listed on DNSBL(s): {names}")
    sb = result.get("safe_browsing") or {}
    if sb.get("status") == "listed":
        add(50, f"Google Safe Browsing: {sb.get('reason')}")
    elif sb.get("status") in ("skipped", "error", "inconclusive"):
        add(10, f"Google Safe Browsing unverified ({sb.get('status')})")

    intel = result.get("threat_intel") or {}
    for src in intel.get("sources", []):
        name, status = src.get("source"), src.get("status")
        if status == "listed":
            pts = {"URLhaus": 45, "PhishTank": 45, "VirusTotal": 30,
                   "AbuseIPDB": 25}.get(name, 30)
            add(pts, f"{name}: {src.get('detail')}")
        elif status == "suspicious":
            add(15, f"{name}: {src.get('detail')}")

    http = result.get("http") or {}
    if http.get("suspicious_redirect"):
        add(40, f"Redirects to suspicious domain: {http.get('final_url')}")
    elif http.get("redirected_to_other_domain"):
        add(15, f"Redirects to a different domain: {http.get('final_url')}")
    ind_weight = 0
    for ind in http.get("indicators", []):
        ind_weight += int(ind.get("weight", 10))
    if ind_weight:
        add(min(ind_weight, 30), f"Hacked/spam indicators in HTTP content ({len(http.get('indicators', []))})")
    if http.get("error"):
        add(5, f"HTTP check error: {http['error']}")

    ssl_info = result.get("ssl") or {}
    for finding in ssl_info.get("findings", []):
        if "EXPIRED" in finding:
            add(15, finding)
        elif "self-signed" in finding:
            add(10, finding)
        elif "expires in" in finding:
            add(5, finding)

    wp = result.get("wordpress") or {}
    for hint in wp.get("hints", []):
        if "CRITICAL" in hint:
            add(15, hint)
        elif "Malware indicator" in hint:
            add(10, hint)
    return min(score, 100), signals


def compute_verdict(result: dict) -> tuple[str, list[str]]:
    """Return (verdict, reasons). Score is computed first if absent."""
    if "score" not in result:
        score, _signals = compute_score(result)
        result["score"] = score
    score = result["score"]
    reasons: list[str] = []
    dnsbl = result.get("dnsbl") or {}
    if dnsbl.get("listed"):
        names = ", ".join(sorted({h["list"] for h in dnsbl["listed"]}))
        reasons.append(f"Listed on DNSBL(s): {names}")
    sb = result.get("safe_browsing") or {}
    if sb.get("status") == "listed":
        reasons.append(f"Google Safe Browsing: {sb.get('reason')}")
    intel = result.get("threat_intel") or {}
    for src in intel.get("sources", []):
        if src.get("status") == "listed":
            reasons.append(f"{src.get('source')}: {src.get('detail')}")
    http = result.get("http") or {}
    if http.get("suspicious_redirect"):
        reasons.append(f"Redirects to suspicious domain: {http.get('final_url')}")
    if score >= 50 or reasons:
        return "BLACKLISTED", reasons or [f"Severity score {score}/100"]

    suspicious: list[str] = []
    if sb.get("status") in ("skipped", "error", "inconclusive"):
        suspicious.append("Google Safe Browsing could not be verified automatically "
                          f"({sb.get('status')}: {sb.get('reason', '')[:120]}) — "
                          "confirm manually via the Transparency Report link")
    suspicious.extend(http.get("findings", []))
    suspicious.extend((result.get("ssl") or {}).get("findings", []))
    if http.get("error"):
        suspicious.append(f"HTTP check error: {http['error']}")
    for src in intel.get("sources", []):
        if src.get("status") == "suspicious":
            suspicious.append(f"{src.get('source')}: {src.get('detail')}")
    if score >= 20 or suspicious:
        return "SUSPICIOUS", suspicious or [f"Severity score {score}/100"]
    return "CLEAN", ["No DNSBL listings, no Safe Browsing matches, "
                     "no suspicious HTTP/SSL findings"]


def format_terminal(result: dict, show_fix_guide: bool = False) -> str:
    """Human-readable terminal report (now with score + timings)."""
    verdict, reasons = result["verdict"], result["reasons"]
    icon = {"CLEAN": "[OK]", "SUSPICIOUS": "[!]", "BLACKLISTED": "[X]"}.get(verdict, "[?]")
    score = result.get("score", 0)
    lines = [
        "=" * 64,
        f"{icon}  {result['target']}  —  {verdict}  (severity {score}/100)",
        "=" * 64,
        f"Domain: {result['domain']}   IPs: {', '.join(result['dnsbl']['ips']) or 'unresolved'}",
        f"Checked: {result['checked_at']}   Time: {result.get('elapsed_s', 0)}s",
        "",
        "Why:",
    ]
    lines.extend(f"  - {r}" for r in reasons)
    lines.append("")
    lines.append(f"Google Safe Browsing: {result['safe_browsing']['status']} — "
                 f"{result['safe_browsing'].get('reason', '')[:160]}")
    if result["safe_browsing"].get("manual_check_url"):
        lines.append(f"  Manual check: {result['safe_browsing']['manual_check_url']}")
    intel = result.get("threat_intel") or {}
    for src in intel.get("sources", []):
        lines.append(f"{src.get('source')}: {src.get('status')} — "
                     f"{(src.get('detail') or '')[:160]}")
    lines.append(f"DNSBLs checked: {len(result['dnsbl']['checked'])}  "
                 f"Listed on: {len(result['dnsbl']['listed'])}")
    for hit in result["dnsbl"]["listed"]:
        lines.append(f"  - {hit['list']}: {hit.get('detail', '')} (answer {hit.get('answer')})")
    lines.append(f"HTTP: {result['http'].get('status')}  Final URL: {result['http'].get('final_url')}")
    ssl_info = result["ssl"]
    if ssl_info.get("status") == "ok":
        lines.append(f"SSL: valid, expires {ssl_info.get('expires')} "
                     f"({ssl_info.get('days_left')} days left), "
                     f"issuer: {ssl_info.get('issuer') or 'n/a'}")
    else:
        lines.append(f"SSL: {ssl_info.get('status')} — {ssl_info.get('reason', '')[:160]}")
    timings = result.get("timings", {})
    if timings:
        lines.append("Timings: " + ", ".join(f"{k} {v}s" for k, v in timings.items()))
    if result["wordpress"]["hints"]:
        lines.append("")
        lines.append("WordPress hints:")
        lines.extend(f"  - {h}" for h in result["wordpress"]["hints"])
    if show_fix_guide or verdict in ("BLACKLISTED", "SUSPICIOUS"):
        lines.append("")
        lines.append(FIX_GUIDE)
    return "\n".join(lines)


def format_html(results: list[dict], title: str = "Blacklist Checker Report") -> str:
    """Clean standalone HTML report for one or more results."""
    esc = html_lib.escape
    rows = []
    for r in results:
        verdict = r["verdict"]
        colour = {"CLEAN": "#15803d", "SUSPICIOUS": "#b45309",
                  "BLACKLISTED": "#b91c1c"}.get(verdict, "#475569")
        score = r.get("score", 0)
        reasons = "".join(f"<li>{esc(str(x))}</li>" for x in r.get("reasons", []))
        intel_rows = "".join(
            f"<tr><td>{esc(str(s.get('source')))}</td><td>{esc(str(s.get('status')))}</td>"
            f"<td>{esc(str(s.get('detail') or ''))}</td></tr>"
            for s in (r.get("threat_intel") or {}).get("sources", []))
        rows.append(f"""
        <section class="card">
          <h2>{esc(r['target'])} <span class="badge" style="background:{colour}">{verdict}</span></h2>
          <p><strong>Severity:</strong> {score}/100</p>
          <div class="bar"><div style="width:{score}%;background:{colour}"></div></div>
          <p>Domain: {esc(r['domain'])} &nbsp; IPs: {esc(', '.join(r['dnsbl'].get('ips') or []) or 'unresolved')}
             &nbsp; Checked: {esc(r['checked_at'])} &nbsp; Time: {r.get('elapsed_s', 0)}s</p>
          <h3>Why</h3><ul>{reasons}</ul>
          <h3>Sources</h3>
          <table><tr><th>Source</th><th>Status</th><th>Detail</th></tr>
          <tr><td>Google Safe Browsing</td><td>{esc(str(r['safe_browsing'].get('status')))}</td>
              <td>{esc(str(r['safe_browsing'].get('reason', '')))}</td></tr>
          <tr><td>DNSBLs</td><td>{len(r['dnsbl'].get('listed') or [])} listed / {len(r['dnsbl'].get('checked') or [])} checked</td>
              <td>{esc(', '.join(h.get('list', '') for h in r['dnsbl'].get('listed') or []) or 'none')}</td></tr>
          {intel_rows}</table>
          <p>HTTP: {esc(str(r['http'].get('status')))} &nbsp; Final URL: {esc(str(r['http'].get('final_url')))}</p>
        </section>""")
    generated = datetime.now(timezone.utc).isoformat()
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{esc(title)}</title>
<style>
body{{font-family:system-ui,Arial,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#0f172a}}
.card{{border:1px solid #cbd5e1;border-radius:10px;padding:16px;margin:16px 0}}
.badge{{color:#fff;padding:2px 10px;border-radius:999px;font-size:.85em}}
.bar{{height:10px;background:#e2e8f0;border-radius:999px;overflow:hidden}}
.bar div{{height:100%}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;font-size:.9em}}
pre{{background:#f1f5f9;padding:12px;border-radius:8px;white-space:pre-wrap}}
</style></head><body>
<h1>🛡️ {esc(title)}</h1><p>Generated {esc(generated)} — Nissan XS Blacklist Checker v2.0.0</p>
{''.join(rows)}
<h2>Removal fix guide</h2><pre>{esc(FIX_GUIDE)}</pre>
</body></html>"""


def to_json(result: dict) -> str:
    """Serialise a result (without the fix guide) as pretty JSON."""
    return json.dumps(result, indent=2, default=str)


def new_result(target: str, domain: str) -> dict:
    """Skeleton result dict, filled in by the CLI."""
    return {
        "tool": "nissan-xs-blacklist-checker",
        "version": "2.0.0",
        "target": target,
        "domain": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "verdict": "SUSPICIOUS",
        "reasons": [],
        "score": 0,
        "elapsed_s": 0.0,
        "timings": {},
        "safe_browsing": {},
        "dnsbl": {},
        "http": {},
        "ssl": {},
        "wordpress": {},
        "threat_intel": {"sources": []},
    }
