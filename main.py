import os, sys, webbrowser
os.chdir(os.path.dirname(os.path.abspath(__file__)))
from soc import detector, dashboard

def main(argv):
    path = "data/events.jsonl"
    if "--file" in argv:
        path = argv[argv.index("--file") + 1]
    elif "--live" in argv:
        from soc import collect_windows; collect_windows.collect(path)
    else:
        from soc import generate_logs; generate_logs.generate(path)
    ev = detector.load(path); alerts = detector.detect(ev)
    dashboard.build(ev, alerts)
    print(f"{len(ev)} events -> {len(alerts)} alerts")
    for a in alerts:
        print(f"[{a['severity']:8}] {a['rule']:36} {a['message']}")
    if "--splunk" in argv:
        from soc import send_to_splunk; send_to_splunk.send(ev, alerts)
    print("\nDashboard: output/dashboard.html   |   Upload analyser: web/index.html")
    if "--open" in argv: webbrowser.open(os.path.abspath("output/dashboard.html"))

if __name__ == "__main__":
    main(sys.argv[1:])
