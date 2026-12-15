import json, random, datetime as dt
random.seed(7)
USERS = ["alice", "bob", "carol", "dave"]

def generate(path="data/events.jsonl"):
    start = dt.datetime.now().replace(hour=8, minute=0, second=0, microsecond=0)
    ev = []
    def add(t, eid, user, ip, lt=3, host="WIN-SRV01"):
        ev.append({"time": t.isoformat(), "EventID": eid, "Account": user,
                   "SourceIP": ip, "LogonType": lt, "Host": host})
    m = lambda x: dt.timedelta(minutes=x)
    s = lambda x: dt.timedelta(seconds=x)
    for _ in range(160):
        t, u = start + m(random.randint(0, 720)), random.choice(USERS)
        ip = f"192.168.1.{random.randint(10, 40)}"
        add(t, 4624, u, ip, random.choice([2, 10]))
        if random.random() < .1: add(t - s(20), 4625, u, ip)
    t0 = start + m(180)
    for i in range(30): add(t0 + s(i * 5), 4625, "administrator", "185.220.101.45")
    add(t0 + s(160), 4740, "administrator", "-")
    add(t0 + s(200), 4624, "administrator", "185.220.101.45", 10)
    t1 = start + m(420)
    for i, u in enumerate(["alice", "bob", "carol", "dave", "admin", "guest"]):
        add(t1 + s(i * 20), 4625, u, "45.155.205.233")
    t2 = start + m(540)
    add(t2, 4720, "svc_backup", "192.168.1.25")
    add(t2 + s(30), 4732, "svc_backup", "192.168.1.25")
    add(start.replace(hour=3, minute=12), 4624, "bob", "203.0.113.77", 10)
    ev.sort(key=lambda e: e["time"])
    with open(path, "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in ev)
    return ev
if __name__ == "__main__":
    print(len(generate()), "events written to data/events.jsonl")
