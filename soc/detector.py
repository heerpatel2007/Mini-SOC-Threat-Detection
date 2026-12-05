import json, csv, datetime as dt
from collections import defaultdict

BRUTE_N, BRUTE_WIN = 5, 300
SPRAY_N, SPRAY_WIN = 4, 600

def load(path="data/events.jsonl"):
    ev = [json.loads(l) for l in open(path) if l.strip()]
    for e in ev: e["_t"] = dt.datetime.fromisoformat(e["time"]).timestamp()
    return ev

def bursts(evs, win, n, distinct=False):
    i = 0
    while i < len(evs):
        j = i
        while j + 1 < len(evs) and evs[j + 1]["_t"] - evs[i]["_t"] <= win: j += 1
        grp = evs[i:j + 1]
        if (len({e["Account"] for e in grp}) if distinct else len(grp)) >= n:
            yield grp; i = j + 1
        else: i += 1

def detect(ev):
    A = []
    def alert(sev, rule, mitre, e, msg):
        A.append({"time": e["time"], "severity": sev, "rule": rule, "mitre": mitre,
                  "source_ip": e["SourceIP"], "account": e["Account"], "message": msg})
    fails, groups = [e for e in ev if e["EventID"] == 4625], defaultdict(list)
    for e in fails: groups[("u", e["SourceIP"], e["Account"])].append(e)
    for (_, ip, user), g in groups.items():
        for b in bursts(g, BRUTE_WIN, BRUTE_N):
            alert("HIGH", "Brute-force attack", "T1110.001", b[-1],
                  f"{len(b)} failed logins for '{user}' from {ip} within 5 minutes")
            win = [e for e in ev if e["EventID"] == 4624 and e["SourceIP"] == ip and e["Account"] == user
                   and 0 <= e["_t"] - b[-1]["_t"] <= 600]
            if win: alert("CRITICAL", "Successful login after brute force", "T1078", win[0],
                          f"'{user}' logged in from {ip} right after the attack - likely compromised")
    byip = defaultdict(list)
    for e in fails: byip[e["SourceIP"]].append(e)
    for ip, g in byip.items():
        for b in bursts(g, SPRAY_WIN, SPRAY_N, distinct=True):
            alert("HIGH", "Password spraying", "T1110.003", b[-1],
                  f"{ip} failed against {len({e['Account'] for e in b})} different accounts in 10 minutes")
    for e in ev:
        if e["EventID"] == 4740: alert("MEDIUM", "Account lockout", "T1110", e, f"Account '{e['Account']}' was locked out")
        elif e["EventID"] == 4720: alert("HIGH", "New user created", "T1136.001", e, f"User '{e['Account']}' was created")
        elif e["EventID"] == 4732: alert("HIGH", "User added to admin group", "T1098", e, f"'{e['Account']}' added to a privileged group")
        elif e["EventID"] == 4624 and dt.datetime.fromisoformat(e["time"]).hour < 5:
            alert("LOW", "Off-hours login", "T1078", e, f"'{e['Account']}' logged in at {e['time'][11:16]} from {e['SourceIP']}")
    A.sort(key=lambda a: a["time"])
    json.dump(A, open("output/alerts.json", "w"), indent=2)
    with open("output/alerts.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=A[0].keys() if A else ["time"]); w.writeheader(); w.writerows(A)
    return A
