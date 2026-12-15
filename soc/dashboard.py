import datetime as dt
from collections import Counter
from html import escape as h

def build(ev, alerts, path="output/dashboard.html"):
    fails = [e for e in ev if e["EventID"] == 4625]
    ok = sum(e["EventID"] == 4624 for e in ev)
    sev = Counter(a["severity"] for a in alerts)
    ips = Counter(e["SourceIP"] for e in fails).most_common(6)
    hours = Counter(e["time"][:13] for e in fails)
    keys = sorted(hours)
    top = max([c for _, c in ips] + [1]); peak = max(list(hours.values()) + [1])
    col = {"CRITICAL": "#ff4d5e", "HIGH": "#ff9f43", "MEDIUM": "#f1c40f", "LOW": "#5dade2"}
    cards = "".join(f'<div class="c"><b style="color:{col[s]}">{sev.get(s,0)}</b>{s.title()}</div>' for s in col)
    bars = "".join(f'<div class="r"><span>{h(i)}</span><i style="width:{n/top*100:.0f}%"></i><em>{n}</em></div>' for i, n in ips)
    tl = "".join(f'<div class="t" title="{k}:00 - {hours[k]} failures" style="height:{hours[k]/peak*100:.0f}%"></div>' for k in keys)
    rows = "".join(f'<tr><td>{a["time"].replace("T"," ")}</td><td style="color:{col[a["severity"]]}">{a["severity"]}</td>'
                   f'<td>{h(a["rule"])}</td><td>{h(a["mitre"])}</td><td>{h(a["source_ip"])}</td><td>{h(a["message"])}</td></tr>'
                   for a in reversed(alerts))
    html = f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Mini SOC Dashboard</title><style>
:root{{--bg:#0f1a1c;--p:#16262a;--tx:#dbe8e6;--mu:#7f9a97;--ln:#26403f}}
body{{margin:0;padding:24px;background:var(--bg);color:var(--tx);font:15px/1.5 Georgia,serif}}
h1{{margin:0 0 4px;font-size:28px}} h2{{font-size:16px;margin:0 0 12px;color:var(--mu);font-weight:normal}}
.sub{{color:var(--mu);margin-bottom:20px}} .g{{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-bottom:14px}}
.c{{background:var(--p);padding:14px;border-left:4px solid var(--ln)}} .c b{{display:block;font-size:34px;line-height:1.1}}
.w{{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));margin-bottom:14px}}
.p{{background:var(--p);padding:16px}} .r{{display:grid;grid-template-columns:120px 1fr 30px;gap:8px;align-items:center;margin:6px 0}}
.r i{{height:12px;background:#ff9f43}} .r em{{color:var(--mu);font-style:normal}}
.tl{{display:flex;align-items:flex-end;gap:4px;height:120px}} .t{{flex:1;background:#5dade2;min-height:2px}}
.s{{overflow-x:auto}} table{{border-collapse:collapse;width:100%;min-width:760px}} td,th{{padding:7px 10px;border-bottom:1px solid var(--ln);text-align:left;font-size:13px}}
th{{color:var(--mu);font-weight:normal}}</style>
<h1>Mini SOC Monitor</h1><div class=sub>{len(ev)} events analysed &middot; generated {dt.datetime.now():%Y-%m-%d %H:%M}</div>
<div class=g>{cards}<div class=c><b>{len(fails)}</b>Failed logins</div><div class=c><b>{ok}</b>Successful logins</div></div>
<div class=w><div class=p><h2>Top sources of failed logins</h2>{bars}</div>
<div class=p><h2>Failed logins per hour</h2><div class=tl>{tl}</div></div></div>
<div class="p s"><h2>Security alerts (newest first)</h2><table><tr><th>Time<th>Severity<th>Rule<th>MITRE<th>Source IP<th>Details</tr>{rows}</table></div>"""
    open(path, "w", encoding="utf-8").write(html)
