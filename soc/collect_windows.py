import subprocess, xml.etree.ElementTree as ET, json, datetime as dt

def local(s):
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc).astimezone().replace(tzinfo=None).isoformat()
IDS = [4624, 4625, 4740, 4720, 4732]
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

def collect(path="data/events.jsonl", limit=3000):
    q = "*[System[(" + " or ".join(f"EventID={i}" for i in IDS) + ")]]"
    out = subprocess.run(["wevtutil", "qe", "Security", f"/q:{q}", f"/c:{limit}", "/rd:true", "/f:xml"],
                         capture_output=True, text=True)
    if out.returncode: raise SystemExit("Cannot read Security log (run as Administrator): " + out.stderr)
    ev = []
    for x in ET.fromstring("<r>" + out.stdout + "</r>").findall("e:Event", NS):
        sy = x.find("e:System", NS)
        d = {n.get("Name"): (n.text or "") for n in x.find("e:EventData", NS)}
        ip = d.get("IpAddress", "-")
        ev.append({"time": local(sy.find("e:TimeCreated", NS).get("SystemTime")[:19]),
                   "EventID": int(sy.find("e:EventID", NS).text),
                   "Account": d.get("TargetUserName", ""), "SourceIP": ip if ip not in ("", "::1") else "-",
                   "LogonType": int(d.get("LogonType") or 0), "Host": sy.find("e:Computer", NS).text})
    ev.sort(key=lambda e: e["time"])
    with open(path, "w") as f: f.writelines(json.dumps(e) + "\n" for e in ev)
    return ev
