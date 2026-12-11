"""Google Safe Browsing checks.

Two tiers:
1. Official Safe Browsing API v4 (``threatMatches:find``) — the
   authoritative check, but it needs a free API key.
2. Public, key-less fallback — the Google Transparency Report lookup
   page. It is JavaScript-driven, so an automated fetch cannot give a
   definitive verdict; we return the manual-check link and mark the
   result ``inconclusive`` rather than pretending we verified it.

Never treat "no API key" as "clean". The verdict logic handles that.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

SAFE_BROWSING_API_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)

TRANSPARENCY_URL = (
    "https://transparencyreport.google.com/safe-browsing/search?url={url}"
)


def check_safe_browsing_api(url: str, api_key: str | None, timeout: float = 10.0) -> dict:
    """Query the Safe Browsing API. Returns a result dict.

    If no key is supplied the check is skipped (status ``skipped``) —
    the caller must not count that as clean.
    """
    if not api_key:
        return {
            "source": "Google Safe Browsing API v4",
            "status": "skipped",
            "reason": "No API key provided. Set GOOGLE_SAFE_BROWSING_API_KEY "
            "or pass --api-key. See README for setup.",
            "matches": [],
        }
    payload = {
        "client": {"clientId": "nissan-xs-blacklist-checker", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    req = urllib.request.Request(
        f"{SAFE_BROWSING_API_URL}?key={api_key}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "ignore")[:300]
        return {
            "source": "Google Safe Browsing API v4",
            "status": "error",
            "reason": f"API returned HTTP {exc.code}: {body}",
            "matches": [],
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "source": "Google Safe Browsing API v4",
            "status": "error",
            "reason": f"Network error calling Safe Browsing API: {exc}",
            "matches": [],
        }

    matches = data.get("matches", [])
    if matches:
        return {
            "source": "Google Safe Browsing API v4",
            "status": "listed",
            "reason": f"{len(matches)} threat match(es) returned by Google",
            "matches": [
                {
                    "threat_type": m.get("threatType"),
                    "platform": m.get("platformType"),
                    "threat": (m.get("threat") or {}).get("url"),
                }
                for m in matches
            ],
        }
    return {
        "source": "Google Safe Browsing API v4",
        "status": "clean",
        "reason": "No threat matches returned by Google",
        "matches": [],
    }


def public_lookup_link(url: str) -> dict:
    """Key-less fallback: the Transparency Report manual-check link."""
    return {
        "source": "Google Transparency Report (public, no key)",
        "status": "inconclusive",
        "reason": "Public page is JavaScript-driven and cannot be "
        "verified automatically. Open the link manually to confirm.",
        "manual_check_url": TRANSPARENCY_URL.format(url=url),
        "matches": [],
    }


def resolve_api_key(cli_key: str | None) -> str | None:
    """Priority: --api-key flag > GOOGLE_SAFE_BROWSING_API_KEY env var."""
    return cli_key or os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY") or None
