"""Entry point for Mini-SOC Threat Detection Platform (FastAPI + Uvicorn)."""

from __future__ import annotations

import socket
import sys
import threading
import webbrowser

import uvicorn

from soc.config import settings


def _find_free_port(start_port: int) -> int:
    for port in range(start_port, start_port + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((settings.host, port))
                return port
            except OSError:
                continue
    raise SystemExit(f"No free port found between {start_port} and {start_port + 19}.")


def main() -> None:
    port = _find_free_port(settings.port)
    hash_frag = "#live" if "--live" in sys.argv else ""
    url = f"http://{settings.host}:{port}/{hash_frag}"
    print(f"Mini-SOC Platform running at {url}\nPress Ctrl+C to stop.")
    if "--no-browser" not in sys.argv:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run("api.server:app", host=settings.host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
