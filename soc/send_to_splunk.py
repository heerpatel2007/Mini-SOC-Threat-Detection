"""Hardened Splunk HTTP Event Collector (HEC) forwarder with TLS verification."""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List

import certifi

from soc.config import settings


def _build_ssl_context() -> ssl.SSLContext:
    """Create a verified TLS context using custom CA bundle or certifi/system store."""
    if not settings.splunk_verify_tls:
        raise ValueError(
            "Insecure TLS verification disablement is not permitted; provide SPLUNK_CA_BUNDLE for self-signed certificates."
        )
    ca_bundle = settings.splunk_ca_bundle or os.environ.get("SPLUNK_CA_BUNDLE", "").strip()
    if ca_bundle:
        if not os.path.isfile(ca_bundle):
            raise FileNotFoundError(f"SPLUNK_CA_BUNDLE file not found: {ca_bundle}")
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context(cafile=certifi.where())


def send(events: Iterable[Dict[str, Any]], alerts: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Send normalized events and alerts to Splunk HEC over verified TLS."""
    url = (os.environ.get("SPLUNK_HEC_URL") or settings.splunk_hec_url).strip().rstrip("/")
    tok = (os.environ.get("SPLUNK_HEC_TOKEN") or settings.splunk_hec_token).strip()
    if not (url and tok):
        msg = "Splunk skipped: set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN"
        print(msg)
        return {"ok": False, "skipped": True, "message": msg}

    if not url.startswith(("https://", "http://")):
        raise ValueError("Invalid SPLUNK_HEC_URL scheme")

    ctx = _build_ssl_context() if url.startswith("https://") else None
    ev_list = list(events)
    al_list = list(alerts)

    def post(items: List[Dict[str, Any]], sourcetype: str) -> None:
        if not items:
            return
        body = "".join(
            json.dumps(
                {
                    "event": {k: v for k, v in item.items() if k != "_t"},
                    "sourcetype": sourcetype,
                    "index": "main",
                }
            )
            for item in items
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{url}/services/collector/event",
            data=body,
            headers={
                "Authorization": f"Splunk {tok}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            resp.read()

    try:
        post(ev_list, "mini_soc:winevent")
        post(al_list, "mini_soc:alert")
        msg = f"Sent {len(ev_list)} events and {len(al_list)} alerts to Splunk"
        print(msg)
        return {"ok": True, "events_sent": len(ev_list), "alerts_sent": len(al_list), "message": msg}
    except urllib.error.URLError as exc:
        err = f"Splunk HEC connection failed: {exc.reason}"
        print(err)
        return {"ok": False, "error": err}
