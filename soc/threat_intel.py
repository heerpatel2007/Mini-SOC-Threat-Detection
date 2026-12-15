"""Threat Intelligence integration: VirusTotal v3 IP reputation & IP Geolocation.

Features SQLite caching, VirusTotal rate limiting, private-IP detection,
and graceful degradation when offline or when optional API keys are absent.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

import requests

from soc.config import settings
from soc.database import db_session

_VT_CALL_TIMESTAMPS: Deque[float] = deque()
_VT_LOCK = threading.Lock()
CACHE_TTL_SECONDS = 6 * 3600


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def validate_ip(ip: str) -> str:
    """Validate IPv4/IPv6 string and return canonical form."""
    cleaned = (ip or "").strip()
    addr = ipaddress.ip_address(cleaned)
    return str(addr)


def is_special_ip(ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "Invalid IP"
    if addr.is_loopback:
        return "Loopback"
    if addr.is_private:
        return "Private / RFC1918"
    if addr.is_link_local:
        return "Link-Local"
    if addr.is_multicast:
        return "Multicast"
    if addr.is_reserved:
        return "Reserved"
    return None


def _vt_rate_limit_allow() -> bool:
    limit = max(1, settings.virustotal_rate_limit_per_min)
    now = time.monotonic()
    with _VT_LOCK:
        while _VT_CALL_TIMESTAMPS and (now - _VT_CALL_TIMESTAMPS[0]) > 60.0:
            _VT_CALL_TIMESTAMPS.popleft()
        if len(_VT_CALL_TIMESTAMPS) >= limit:
            return False
        _VT_CALL_TIMESTAMPS.append(now)
        return True


def _query_virustotal(ip: str) -> Dict[str, Any]:
    api_key = settings.virustotal_api_key
    if not api_key:
        return {"available": False, "reason": "VIRUSTOTAL_API_KEY not configured"}
    if not _vt_rate_limit_allow():
        return {"available": False, "rate_limited": True, "reason": "VirusTotal rate limit reached; try again shortly"}

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        resp = requests.get(url, headers={"x-apikey": api_key}, timeout=8)
        if resp.status_code == 429:
            return {"available": False, "rate_limited": True, "reason": "VirusTotal API quota/rate limit exceeded (HTTP 429)"}
        if resp.status_code == 401:
            return {"available": False, "reason": "Invalid VirusTotal API key (HTTP 401)"}
        if resp.status_code != 200:
            return {"available": False, "reason": f"VirusTotal returned HTTP {resp.status_code}"}
        payload = resp.json()
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "available": True,
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "reputation": int(attrs.get("reputation", 0)),
            "asn": str(attrs.get("asn", "")),
            "as_owner": str(attrs.get("as_owner", "")),
            "country": str(attrs.get("country", "")),
            "network": str(attrs.get("network", "")),
        }
    except requests.RequestException as exc:
        return {"available": False, "reason": f"VirusTotal unreachable: {exc.__class__.__name__}"}


def _query_geolocation(ip: str) -> Dict[str, Any]:
    try:
        if settings.ip_geo_provider == "ipinfo" and settings.ipinfo_token:
            resp = requests.get(
                f"https://ipinfo.io/{ip}/json",
                headers={"Authorization": f"Bearer {settings.ipinfo_token}"},
                timeout=6,
            )
            if resp.status_code == 200:
                d = resp.json()
                org = d.get("org", "")
                asn = org.split(" ", 1)[0] if org.startswith("AS") else ""
                isp = org.split(" ", 1)[1] if " " in org and asn else org
                return {
                    "available": True,
                    "country": d.get("country", ""),
                    "region": d.get("region", ""),
                    "city": d.get("city", ""),
                    "isp": isp,
                    "asn": asn,
                    "network": d.get("ip", ip),
                }
        # Default: ip-api.com (no key required for standard lookup; falls back gracefully offline)
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,as,query",
            timeout=6,
        )
        if resp.status_code == 200:
            d = resp.json()
            if d.get("status") == "success":
                as_field = str(d.get("as", ""))
                asn = as_field.split(" ", 1)[0] if as_field else ""
                return {
                    "available": True,
                    "country": d.get("country", ""),
                    "region": d.get("regionName", ""),
                    "city": d.get("city", ""),
                    "isp": d.get("isp", ""),
                    "asn": asn,
                    "network": d.get("query", ip),
                }
            return {"available": False, "reason": d.get("message", "Geolocation lookup failed")}
        return {"available": False, "reason": f"Geolocation returned HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        return {"available": False, "reason": f"Geolocation service unreachable: {exc.__class__.__name__}"}


def _row_to_intel(row) -> Dict[str, Any]:
    d = dict(row)
    vt_raw = json.loads(d.pop("vt_raw_json", "{}") or "{}")
    geo_raw = json.loads(d.pop("geo_raw_json", "{}") or "{}")
    return {
        "ip_address": d["ip_address"],
        "cached": True,
        "updated_at": d["updated_at"],
        "virustotal": {
            "available": d["vt_malicious"] is not None,
            "malicious": d["vt_malicious"],
            "suspicious": d["vt_suspicious"],
            "harmless": d["vt_harmless"],
            "undetected": d["vt_undetected"],
            "reputation": d["vt_reputation"],
            "reason": vt_raw.get("reason", ""),
        },
        "geolocation": {
            "available": bool(d["country"] or d["isp"] or d["asn"]),
            "country": d["country"],
            "region": d["region"],
            "city": d["city"],
            "isp": d["isp"],
            "asn": d["asn"],
            "network": d["network"],
            "reason": geo_raw.get("reason", ""),
        },
    }


def lookup_ip(
    ip: str,
    *,
    force_refresh: bool = False,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Lookup IP reputation (VirusTotal) and Geolocation with SQLite caching."""
    canonical = validate_ip(ip)
    special = is_special_ip(canonical)
    now = _now_iso()

    if special:
        result = {
            "ip_address": canonical,
            "cached": False,
            "is_private": True,
            "updated_at": now,
            "virustotal": {"available": False, "reason": f"Skipped external lookup ({special} IP)"},
            "geolocation": {
                "available": True,
                "country": "Internal / Local",
                "region": special,
                "city": "-",
                "isp": "Local Network",
                "asn": "-",
                "network": canonical,
            },
        }
        return result

    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM threat_intel_cache WHERE ip_address = ?", (canonical,)).fetchone()
        if row and not force_refresh:
            try:
                age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(row["updated_at"])).total_seconds()
                if age <= CACHE_TTL_SECONDS:
                    return _row_to_intel(row)
            except ValueError:
                pass

    vt = _query_virustotal(canonical)
    geo = _query_geolocation(canonical)
    # Fill ASN/country from VT if geo was offline
    if not geo.get("available") and vt.get("available"):
        geo = {
            "available": bool(vt.get("country") or vt.get("as_owner")),
            "country": vt.get("country", ""),
            "region": "",
            "city": "",
            "isp": vt.get("as_owner", ""),
            "asn": f"AS{vt['asn']}" if vt.get("asn") else "",
            "network": vt.get("network", canonical),
            "reason": geo.get("reason", ""),
        }

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO threat_intel_cache (
                ip_address, vt_malicious, vt_suspicious, vt_harmless, vt_undetected, vt_reputation,
                vt_raw_json, country, region, city, isp, asn, network, geo_raw_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip_address) DO UPDATE SET
                vt_malicious = COALESCE(excluded.vt_malicious, threat_intel_cache.vt_malicious),
                vt_suspicious = COALESCE(excluded.vt_suspicious, threat_intel_cache.vt_suspicious),
                vt_harmless = COALESCE(excluded.vt_harmless, threat_intel_cache.vt_harmless),
                vt_undetected = COALESCE(excluded.vt_undetected, threat_intel_cache.vt_undetected),
                vt_reputation = COALESCE(excluded.vt_reputation, threat_intel_cache.vt_reputation),
                vt_raw_json = excluded.vt_raw_json,
                country = CASE WHEN excluded.country != '' THEN excluded.country ELSE threat_intel_cache.country END,
                region = CASE WHEN excluded.region != '' THEN excluded.region ELSE threat_intel_cache.region END,
                city = CASE WHEN excluded.city != '' THEN excluded.city ELSE threat_intel_cache.city END,
                isp = CASE WHEN excluded.isp != '' THEN excluded.isp ELSE threat_intel_cache.isp END,
                asn = CASE WHEN excluded.asn != '' THEN excluded.asn ELSE threat_intel_cache.asn END,
                network = CASE WHEN excluded.network != '' THEN excluded.network ELSE threat_intel_cache.network END,
                geo_raw_json = excluded.geo_raw_json,
                updated_at = excluded.updated_at
            """,
            (
                canonical,
                vt.get("malicious") if vt.get("available") else None,
                vt.get("suspicious") if vt.get("available") else None,
                vt.get("harmless") if vt.get("available") else None,
                vt.get("undetected") if vt.get("available") else None,
                vt.get("reputation") if vt.get("available") else None,
                json.dumps(vt),
                geo.get("country", ""),
                geo.get("region", ""),
                geo.get("city", ""),
                geo.get("isp", ""),
                geo.get("asn", ""),
                geo.get("network", ""),
                json.dumps(geo),
                now,
            ),
        )
        saved = conn.execute("SELECT * FROM threat_intel_cache WHERE ip_address = ?", (canonical,)).fetchone()
        out = _row_to_intel(saved)
        out["cached"] = False
        return out


def list_cached_intel(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM threat_intel_cache ORDER BY updated_at DESC").fetchall()
        return [_row_to_intel(r) for r in rows]


def enrich_suspicious_ips(limit: int = 10, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Automatically enrich top suspicious external IPs observed in alerts."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT source_ip, COUNT(*) AS cnt
            FROM alerts
            WHERE is_simulated = 0 AND source_ip != '-'
            GROUP BY source_ip
            ORDER BY cnt DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    results: List[Dict[str, Any]] = []
    for r in rows:
        ip = r["source_ip"]
        try:
            canonical = validate_ip(ip)
        except ValueError:
            continue
        if is_special_ip(canonical):
            continue
        intel = lookup_ip(canonical, db_path=db_path)
        intel["alert_hits"] = r["cnt"]
        results.append(intel)
    return results
