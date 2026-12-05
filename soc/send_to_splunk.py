import os, json, ssl, urllib.request

def send(events, alerts):
    url, tok = os.environ.get("SPLUNK_HEC_URL"), os.environ.get("SPLUNK_HEC_TOKEN")
    if not (url and tok): return print("Splunk skipped: set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN")
    ctx = ssl._create_unverified_context()
    def post(items, st):
        body = "".join(json.dumps({"event": {k: v for k, v in i.items() if k != "_t"},
                                   "sourcetype": st, "index": "main"}) for i in items)
        req = urllib.request.Request(url + "/services/collector/event", body.encode(),
                                     {"Authorization": "Splunk " + tok})
        urllib.request.urlopen(req, context=ctx).read()
    post(events, "mini_soc:winevent"); post(alerts, "mini_soc:alert")
    print("Sent", len(events), "events and", len(alerts), "alerts to Splunk")
