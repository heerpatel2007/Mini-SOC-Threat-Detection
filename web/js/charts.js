export const esc = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

export function riskLevel(score) {
  if (score >= 70) return ["Critical", "var(--cr)"];
  if (score >= 40) return ["High", "var(--hi)"];
  if (score >= 15) return ["Elevated", "var(--me)"];
  return ["Low", "var(--ok)"];
}

export function renderGauge(el, score) {
  const [label, col] = riskLevel(score);
  const arc = "M20 100A80 80 0 0 1 180 100";
  el.innerHTML = `<svg viewBox="0 0 200 122">
    <path d="${arc}" fill="none" stroke="var(--ln)" stroke-width="14" stroke-linecap="round"/>
    <path d="${arc}" fill="none" stroke="${col}" stroke-width="14" stroke-linecap="round" stroke-dasharray="${(score * 2.513).toFixed(1)} 251.3"/>
    <text x="100" y="90" text-anchor="middle" font-size="40" font-weight="700" fill="var(--tx)">${score}</text>
    <text x="100" y="114" text-anchor="middle" font-size="13" fill="${col}">${label} Risk</text>
  </svg>`;
  return col;
}

export function renderDonut(el, dist) {
  const keys = [
    ["CRITICAL", "var(--cr)", "Critical"],
    ["HIGH", "var(--hi)", "High"],
    ["MEDIUM", "var(--me)", "Medium"],
    ["LOW", "var(--lo)", "Low"],
  ];
  const total = keys.reduce((acc, [k]) => acc + (dist[k] || 0), 0);
  const C = 251.3;
  const denom = total || 1;
  let offset = 0;
  const segs = keys
    .map(([k, col]) => {
      const n = dist[k] || 0;
      const len = (n / denom) * C;
      const out = n
        ? `<circle cx="60" cy="60" r="40" fill="none" stroke="${col}" stroke-width="14" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 60 60)"/>`
        : "";
      offset += len;
      return out;
    })
    .join("");
  el.innerHTML = `<svg viewBox="0 0 120 120">
      <circle cx="60" cy="60" r="40" fill="none" stroke="var(--ln)" stroke-width="14"/>
      ${segs}
      <text x="60" y="67" text-anchor="middle" font-size="22" font-weight="700" fill="var(--tx)">${total}</text>
    </svg>
    <div class="leg">${keys.map(([k, col, lbl]) => `<span><i style="background:${col}"></i>${lbl}: ${dist[k] || 0}</span>`).join("")}</div>`;
}

export function renderBars(el, items, color = "var(--hi)", labelKey = "label", valKey = "count") {
  if (!items || !items.length) {
    el.innerHTML = '<div class="mu">No data recorded yet</div>';
    return;
  }
  const maxVal = Math.max(1, ...items.map((x) => x[valKey] || 0));
  el.innerHTML = items
    .map((x) => {
      const lbl = x[labelKey];
      const val = x[valKey];
      const pct = ((val / maxVal) * 100).toFixed(1);
      return `<div class="r"><span title="${esc(lbl)}">${esc(lbl)}</span><div><i style="width:${pct}%;background:${color}"></i></div><em>${val}</em></div>`;
    })
    .join("");
}

export function renderTrendChart(el, points, labelKey = "date", valKey = "count") {
  if (!points || !points.length) {
    el.innerHTML = '<div class="mu">No trend data available yet</div>';
    return;
  }
  const W = 560;
  const H = 150;
  const pad = 16;
  const mx = Math.max(1, ...points.map((p) => p[valKey]));
  const step = points.length > 1 ? (W - pad * 2) / (points.length - 1) : 0;
  const coords = points.map((p, i) => [
    points.length === 1 ? W / 2 : pad + i * step,
    H - 22 - (p[valKey] / mx) * (H - 42),
  ]);
  const line = coords.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("");
  const area = `${line} L${coords[coords.length - 1][0].toFixed(1)},${H - 22} L${coords[0][0].toFixed(1)},${H - 22} Z`;
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto">
    <path d="${area}" fill="color-mix(in srgb,var(--ac) 25%,transparent)"/>
    <path d="${line}" fill="none" stroke="var(--ac)" stroke-width="2.5"/>
    ${coords
      .map(
        ([x, y], i) =>
          `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4" fill="var(--ac)"><title>${esc(points[i][labelKey])}: ${points[i][valKey]} alerts</title></circle>`
      )
      .join("")}
  </svg>
  <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--mu)">
    <span>${esc(points[0][labelKey])}</span>
    <span>${esc(points[points.length - 1][labelKey])}</span>
  </div>`;
}

export function renderHeatmap(el, rows) {
  if (!rows || !rows.length) {
    el.innerHTML = '<div class="mu">No failed login activity recorded</div>';
    return;
  }
  const mx = Math.max(1, ...rows.flatMap((r) => r.hours));
  el.innerHTML =
    `<div class="hr"><b>Date</b><div style="display:flex;justify-content:space-between;font-size:11px;color:var(--mu)"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>23:00</span></div></div>` +
    rows
      .map(
        (r) => `<div class="hr"><b>${esc(r.date)}</b><div class="cells">${r.hours
          .map(
            (n, h) =>
              `<i title="${esc(r.date)} ${String(h).padStart(2, "0")}:00 — ${n} failed" style="${
                n ? `background:var(--hi);opacity:${(0.25 + (0.75 * n) / mx).toFixed(2)}` : ""
              }"></i>`
          )
          .join("")}</div></div>`
      )
      .join("");
}
