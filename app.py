import http.server, json, os, sys, threading, webbrowser
from urllib.parse import urlparse, parse_qs
ROOT = os.path.dirname(os.path.abspath(__file__)); os.chdir(ROOT)
from soc import generate_logs, collect_windows

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/api/events":
            src = parse_qs(u.query).get("source", ["demo"])[0]
            try:
                data = collect_windows.collect() if src == "live" else generate_logs.generate()
                code = 200
            except BaseException as e:
                msg = str(e) or e.__class__.__name__
                if "wevtutil" in msg: msg = "Live Windows logs only work on a Windows PC. Use demo data or upload a log file instead."
                if "denied" in msg.lower(): msg += " - close this window and start PowerShell with 'Run as administrator'."
                data, code = {"error": msg}, 500
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
            return
        if u.path == "/download/alerts.csv":
            f = os.path.join(ROOT, "output", "alerts.csv")
            if not os.path.exists(f): return self.send_error(404, "No alerts exported yet")
            body = open(f, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="alerts.csv"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
            return
        if u.path in ("/", "/index.html"): self.path = "/web/index.html"
        super().do_GET()
    def do_POST(self):
        if urlparse(self.path).path != "/api/export": return self.send_error(404)
        text = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8")
        os.makedirs("output", exist_ok=True)
        with open("output/alerts.csv", "w", encoding="utf-8-sig", newline="") as f: f.write(text)
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass

def main():
    server = None
    for port in range(8000, 8020):
        try: server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler); break
        except OSError: continue
    if not server: sys.exit("No free port found between 8000 and 8019.")
    url = f"http://127.0.0.1:{server.server_port}/" + ("#live" if "--live" in sys.argv else "")
    print(f"Mini SOC is running at {url}\nPress Ctrl+C to stop.")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: print("\nStopped.")

if __name__ == "__main__":
    main()
