import { esc, renderBars, renderDonut, renderGauge, renderHeatmap, renderTrendChart } from "./charts.js";

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

let CURRENT_USER = null;
let CURRENT_PAGE = "overview";
let SEEN_NOTIF_IDS = new Set();

const PAGE_TITLES = {
  overview: "Overview Dashboard",
  events: "Security Events",
  alerts: "Alerts",
  incidents: "Incident Management & L2 Escalations",
  timeline: "Attack Timeline & Correlation",
  mitre: "MITRE ATT&CK Coverage",
  "threat-intel": "Threat Intelligence",
  assets: "Asset Inventory",
  rules: "Detection Rules",
  analytics: "Security Analytics",
  reports: "Security Reports",
  settings: "Settings & Integrations",
};

function showMsg(text, isErr = false) {
  const el = $("#bannerMsg");
  if (!text) {
    el.classList.add("hide");
    return;
  }
  el.textContent = text;
  el.className = "msg" + (isErr ? " err" : "");
}

function openModal(title, html) {
  $("#modalTitle").textContent = title;
  $("#modalBody").innerHTML = html;
  $("#modalBg").classList.remove("hide");
}
function closeModal() {
  $("#modalBg").classList.add("hide");
}
$("#modalClose").onclick = closeModal;
$("#modalBg").onclick = (e) => {
  if (e.target === $("#modalBg")) closeModal();
};

async function api(url, opts = {}) {
  const res = await fetch(url, { credentials: "same-origin", ...opts });
  const ct = res.headers.get("content-type") || "";
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    setLoggedOut();
    throw new Error("Session expired. Please log in again.");
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    if (ct.includes("application/json")) {
      const err = await res.json();
      detail = err.detail || err.error || detail;
    }
    throw new Error(detail);
  }
  if (ct.includes("application/json")) return res.json();
  return res;
}

const sevBadge = (s) => `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
const fmtTs = (t) => esc(String(t || "").replace("T", " ").slice(0, 19));

function setLoggedIn(user) {
  CURRENT_USER = user;
  $("#loginView").classList.add("hide");
  $("#appShell").classList.remove("hide");
  $("#uName").textContent = user.display_name;
  const rt = $("#uRole");
  rt.textContent = user.role === "SOC_L2" ? "SOC L2" : "SOC L1";
  rt.className = "role-tag" + (user.role === "SOC_L2" ? " l2" : "");
  $("#badgeEsc").classList.toggle("hide", user.role !== "SOC_L2");
  switchPage("overview");
  refreshBadges();
}

function setLoggedOut() {
  CURRENT_USER = null;
  $("#l2OverviewAlertBox").classList.add("hide");
  $("#escQueuePanel").classList.add("hide");
  $("#l1SentEscPanel").classList.add("hide");
  $("#appShell").classList.add("hide");
  $("#loginView").classList.remove("hide");
}

async function checkSession() {
  try {
    const me = await api("/api/auth/me");
    if (me.authenticated && me.user) setLoggedIn(me.user);
    else setLoggedOut();
  } catch {
    setLoggedOut();
  }
}

$("#loginForm").onsubmit = async (e) => {
  e.preventDefault();
  $("#loginErr").classList.add("hide");
  try {
    const data = await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("#loginUser").value.trim(), password: $("#loginPass").value }),
    });
    $("#loginPass").value = "";
    setLoggedIn(data.user);
  } catch (err) {
    $("#loginErr").textContent = err.message;
    $("#loginErr").classList.remove("hide");
  }
};

$("#btnLogout").onclick = async () => {
  await api("/api/auth/logout", { method: "POST" });
  setLoggedOut();
};

function switchPage(page) {
  CURRENT_PAGE = page;
  $$("#navMenu button").forEach((b) => b.classList.toggle("on", b.dataset.page === page));
  $$("main section[data-view]").forEach((s) => s.classList.toggle("hide", s.dataset.view !== page));
  $("#pageTitle").textContent = PAGE_TITLES[page] || page;
  showMsg("");
  loadPage(page);
}

$$("#navMenu button").forEach((b) => (b.onclick = () => switchPage(b.dataset.page)));
$("#btnRefresh").onclick = () => loadPage(CURRENT_PAGE);
$("#btnGoEscalations").onclick = () => switchPage("incidents");

async function refreshBadges() {
  if (!CURRENT_USER) return;
  try {
    const [an, escData, notifData] = await Promise.all([
      api("/api/analytics"),
      api("/api/escalations"),
      api("/api/notifications?limit=10"),
    ]);
    $("#badgeAlerts").textContent = an.summary.total_alerts;
    $("#badgeEsc").textContent = escData.pending_count;

    // Trigger browser notification for new CRITICAL/HIGH browser-queued notifications
    for (const n of notifData.items || []) {
      if (n.channel === "browser" && !SEEN_NOTIF_IDS.has(n.id)) {
        SEEN_NOTIF_IDS.add(n.id);
        if (window.Notification && Notification.permission === "granted" && SEEN_NOTIF_IDS.size > 1) {
          new Notification(n.title, { body: n.message.slice(0, 140) });
        }
      }
    }
  } catch {}
}

// --- 1. Overview ---
async function loadOverview() {
  const [an, escData] = await Promise.all([api("/api/analytics"), api("/api/escalations")]);
  const s = an.summary;
  $("#pageSub").textContent = `${s.total_events} events · ${s.total_alerts} alerts · ${s.active_incidents} active incidents`;

  const l2Box = $("#l2OverviewAlertBox");
  const pendingEsc = (escData.items || []).filter((x) => x.status !== "Resolved");
  if (CURRENT_USER?.role === "SOC_L2") {
    l2Box.classList.remove("hide");
    $("#tblOverviewEscalations").innerHTML = pendingEsc.length
      ? `<tr><th>Code</th><th>Severity</th><th>Escalated Item</th><th>Reason (From L1)</th><th>Status</th><th>Action</th></tr>` +
        pendingEsc
          .slice(0, 5)
          .map(
            (e) => `<tr>
              <td><b>${esc(e.escalation_code)}</b></td>
              <td>${sevBadge(e.severity)}</td>
              <td>${esc(e.title)}<div class="mu" style="font-size:12px">${esc(e.summary)}</div></td>
              <td>${esc(e.reason)}<div class="mu" style="font-size:11.5px">By ${esc(e.l1_analyst)}</div></td>
              <td>${esc(e.status)}</td>
              <td>${
                CURRENT_USER?.role === "SOC_L2"
                  ? `<button class="btn sm pri" data-review-esc="${e.id}">Review</button>`
                  : `<span class="mu">L2 Queue</span>`
              }</td>
            </tr>`
          )
          .join("")
      : `<tr><td class="mu">No open escalations from SOC L1.</td></tr>`;
    $$("[data-review-esc]").forEach((b) => (b.onclick = () => openEscalationReviewModal(Number(b.dataset.reviewEsc))));
  } else {
    l2Box.classList.add("hide");
  }

  const kpis = [
    [s.total_events, "Total Events"],
    [s.total_alerts, "Total Alerts"],
    [s.critical_alerts, "Critical Alerts"],
    [s.high_alerts, "High Alerts"],
    [s.active_incidents, "Active Incidents"],
    [s.resolved_incidents, "Resolved Incidents"],
    [s.pending_l2_escalations, "L1->L2 Escalations"],
  ];
  $("#overviewKpis").innerHTML = kpis.map(([v, l]) => `<div class="kpi"><b>${v}</b><span>${l}</span></div>`).join("");

  const glow = renderGauge($("#overviewGauge"), s.risk_score);
  $("#gaugeCard").style.setProperty("--glow", glow);
  renderTrendChart($("#overviewTrend"), an.daily_trends, "date", "count");
  renderDonut($("#overviewDonut"), an.severity_distribution);
  renderBars($("#overviewTopIps"), an.most_suspicious_ips, "var(--hi)");
  renderBars($("#overviewTopAccts"), an.most_attacked_accounts, "var(--lo)");

  $("#overviewFeed").innerHTML = an.latest_alerts.length
    ? an.latest_alerts
        .map(
          (a) => `<li>
            <i style="background:var(--${a.severity === "CRITICAL" ? "cr" : a.severity === "HIGH" ? "hi" : a.severity === "MEDIUM" ? "me" : "lo"})"></i>
            <div><strong>${esc(a.rule_name)}</strong> ${sevBadge(a.severity)}<div class="mu" style="font-size:12.5px">${esc(a.message)}</div><small class="mu">${esc(a.time)} · ${esc(a.host)}</small></div>
          </li>`
        )
        .join("")
    : `<li class="mu">No alerts yet. Click "Load Demo Attack Data" or upload a log file to start.</li>`;
}

// --- 2. Security Events ---
async function loadEvents() {
  const q = new URLSearchParams();
  if ($("#evSearch").value.trim()) q.set("search", $("#evSearch").value.trim());
  if ($("#evIdFilter").value.trim()) q.set("event_id", $("#evIdFilter").value.trim());
  const data = await api("/api/events?" + q.toString());
  $("#pageSub").textContent = `Showing ${data.items.length} of ${data.total} normalized events`;
  $("#tblEvents").innerHTML =
    `<tr><th>Time</th><th>Event</th><th>Account</th><th>Source IP</th><th>Host</th><th>Logon</th><th>Actions</th></tr>` +
    (data.items.length
      ? data.items
          .map(
            (e) => `<tr>
              <td class="ts-col">${fmtTs(e.time)}</td>
              <td><b>${e.event_id}</b> ${esc(e.event_name)}</td>
              <td>${esc(e.account)}</td>
              <td>${esc(e.source_ip)}</td>
              <td>${esc(e.host)}</td>
              <td>${e.logon_type || "-"}</td>
              <td class="act-col">
                <div class="btn-group">
                  <button class="btn sm" data-raw-ev='${esc(JSON.stringify(e))}'>Inspect</button>
                  <button class="btn sm danger" data-esc-type="event" data-esc-id="${e.id}" data-esc-label="Event ${e.event_id} (${esc(e.account)} / ${esc(e.source_ip)})">Escalate to L2</button>
                </div>
              </td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="7" class="mu">No events found.</td></tr>`);

  $$("[data-raw-ev]").forEach(
    (b) =>
      (b.onclick = () => {
        const obj = JSON.parse(b.dataset.rawEv);
        openModal(`Event #${obj.id} (${obj.event_id})`, `<pre class="raw">${esc(JSON.stringify(obj, null, 2))}</pre>`);
      })
  );
  bindEscalateButtons();
}
$("#btnEvFilter").onclick = loadEvents;

// --- 3. Alerts ---
async function loadAlerts() {
  const q = new URLSearchParams();
  if ($("#alSevFilter").value) q.set("severity", $("#alSevFilter").value);
  if ($("#alSearch").value.trim()) q.set("search", $("#alSearch").value.trim());
  const data = await api("/api/alerts?" + q.toString());
  $("#pageSub").textContent = `${data.total} security alerts`;
  $("#tblAlerts").innerHTML =
    `<tr><th>Time</th><th>Severity</th><th>Rule</th><th>MITRE</th><th>Source IP</th><th>Account</th><th>Host</th><th>Details</th><th>Actions</th></tr>` +
    (data.items.length
      ? data.items
          .map(
            (a) => `<tr>
              <td class="ts-col">${fmtTs(a.time)}</td>
              <td>${sevBadge(a.severity)}</td>
              <td><b>${esc(a.rule_name)}</b>${a.false_positive ? ' <span class="badge">FP</span>' : ""}</td>
              <td><code>${esc(a.mitre_technique)}</code></td>
              <td>${esc(a.source_ip)}</td>
              <td>${esc(a.account)}</td>
              <td>${esc(a.host)}</td>
              <td>${esc(a.message)}</td>
              <td class="act-col">
                <div class="btn-group">
                  <button class="btn sm pri" data-ai-alert="${a.id}">AI Explain</button>
                  <button class="btn sm" data-fp-alert="${a.id}">${a.false_positive ? "Unmark FP" : "Mark FP"}</button>
                  <button class="btn sm danger" data-esc-type="alert" data-esc-id="${a.id}" data-esc-label="${esc(a.rule_name)}">Escalate to L2</button>
                </div>
              </td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="9" class="mu">No matching alerts.</td></tr>`);

  $$("[data-ai-alert]").forEach((b) => (b.onclick = () => showAiExplanation(Number(b.dataset.aiAlert))));
  $$("[data-fp-alert]").forEach(
    (b) =>
      (b.onclick = async () => {
        await api(`/api/alerts/${b.dataset.fpAlert}/false-positive`, { method: "POST" });
        loadAlerts();
      })
  );
  bindEscalateButtons();
}
$("#btnAlFilter").onclick = loadAlerts;

async function showAiExplanation(alertId) {
  openModal("AI Alert Explanation", '<div class="mu">Analyzing alert telemetry...</div>');
  try {
    const exp = await api(`/api/alerts/${alertId}/explain`);
    openModal(
      `AI Alert Explanation (Alert #${alertId})`,
      `<div class="mu" style="margin-bottom:10px">Source: <code>${esc(exp.source)}</code>${exp.llm_note ? " · " + esc(exp.llm_note) : ""}</div>
       <h3>What happened?</h3><p>${esc(exp.what_happened)}</p>
       <h3>Why was it detected?</h3><p>${esc(exp.why_detected)}</p>
       <h3>Why is it dangerous?</h3><p>${esc(exp.why_dangerous)}</p>
       <h3>MITRE ATT&amp;CK Mapping</h3><p><b>${esc(exp.mitre_mapping.technique_id)} — ${esc(exp.mitre_mapping.technique_name)}</b> (${esc(exp.mitre_mapping.tactic)})<br>${esc(exp.mitre_mapping.description)}</p>
       <h3>Recommended Investigation</h3><ul>${exp.recommended_investigation.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>
       <h3>Defensive Recommendations</h3><ul>${exp.defensive_recommendations.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`
    );
  } catch (err) {
    openModal("AI Alert Explanation", `<div class="msg err">${esc(err.message)}</div>`);
  }
}

// --- Escalate to L2 Modal & L2 Review Modal ---
function bindEscalateButtons() {
  $$("[data-esc-id]").forEach((b) => {
    b.onclick = () => {
      const targetType = b.dataset.escType;
      const targetId = Number(b.dataset.escId);
      const label = b.dataset.escLabel;
      openModal(
        "Escalate Critical Item to SOC L2",
        `<p>Target: <strong>${esc(label)}</strong></p>
         <form id="escForm">
           <label>Severity Override</label>
           <select id="escSev" style="width:100%;margin:6px 0 10px">
             <option value="CRITICAL">CRITICAL</option>
             <option value="HIGH">HIGH</option>
             <option value="MEDIUM">MEDIUM</option>
           </select>
           <label>Escalation Reason / L1 Triage Summary</label>
           <textarea id="escReason" rows="4" style="width:100%;margin-top:6px" placeholder="Describe why SOC L2 investigation is required..." required></textarea>
           <button type="submit" class="btn pri" style="margin-top:12px">Send to SOC L2 Queue</button>
         </form>`
      );
      $("#escForm").onsubmit = async (ev) => {
        ev.preventDefault();
        await api("/api/escalations", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target_type: targetType,
            target_id: targetId,
            reason: $("#escReason").value,
            severity_override: $("#escSev").value,
          }),
        });
        closeModal();
        showMsg("Escalated to SOC L2 queue successfully.");
        refreshBadges();
        if (CURRENT_PAGE === "incidents" || CURRENT_PAGE === "overview") loadPage(CURRENT_PAGE);
      };
    };
  });
}

async function openEscalationReviewModal(escId) {
  const data = await api("/api/escalations");
  const item = (data.items || []).find((x) => x.id === escId);
  if (!item) return;
  openModal(
    `L2 Review: ${item.escalation_code}`,
    `<p><strong>${esc(item.title)}</strong> ${sevBadge(item.severity)}</p>
     <p class="mu">${esc(item.summary)}</p>
     <p><b>L1 Analyst:</b> ${esc(item.l1_analyst)}<br><b>L1 Reason:</b> ${esc(item.reason)}</p>
     <form id="l2ReviewForm">
       <label>Escalation Status</label>
       <select id="l2Status" style="width:100%;margin:6px 0 10px">
         ${["Pending Review", "Acknowledged", "Investigating", "Resolved", "Returned to L1"]
           .map((st) => `<option ${st === item.status ? "selected" : ""}>${st}</option>`)
           .join("")}
       </select>
       <label>SOC L2 Investigation Notes</label>
       <textarea id="l2Notes" rows="4" style="width:100%;margin-top:6px">${esc(item.l2_notes)}</textarea>
       <button type="submit" class="btn pri" style="margin-top:12px">Update Escalation</button>
     </form>`
  );
  $("#l2ReviewForm").onsubmit = async (e) => {
    e.preventDefault();
    await api(`/api/escalations/${escId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: $("#l2Status").value, l2_notes: $("#l2Notes").value }),
    });
    closeModal();
    showMsg(`Escalation ${item.escalation_code} updated.`);
    refreshBadges();
    loadPage(CURRENT_PAGE);
  };
}

// --- 4. Incidents & Escalations ---
async function loadIncidents() {
  const escQ = $("#escStatusFilter").value ? `?status=${encodeURIComponent($("#escStatusFilter").value)}` : "";
  const incQ = new URLSearchParams({
    search: $("#incSearch").value.trim(),
    status: $("#incStatusFilter").value,
    severity: $("#incSevFilter").value,
    sort_by: $("#incSortBy").value,
  });
  const [escData, incData] = await Promise.all([
    api("/api/escalations" + escQ),
    api("/api/incidents?" + incQ.toString()),
  ]);
  const isL2 = CURRENT_USER?.role === "SOC_L2";
  $("#escQueuePanel").classList.toggle("hide", !isL2);
  $("#l1SentEscPanel").classList.toggle("hide", isL2 || !(escData.items || []).length);

  $("#pageSub").textContent = isL2
    ? `${incData.total} incidents · ${escData.pending_count} pending L2 escalations`
    : `${incData.total} incidents · ${escData.total} escalation(s) sent to L2`;

  if (isL2) {
    $("#tblEscalations").innerHTML =
      `<tr><th>Code</th><th>Severity</th><th>Title &amp; Summary</th><th>L1 Reason</th><th>Status</th><th>L2 Notes</th><th>Action</th></tr>` +
      (escData.items.length
        ? escData.items
            .map(
              (e) => `<tr>
                <td><b>${esc(e.escalation_code)}</b><div class="mu" style="font-size:11px">${esc(e.created_at)}</div></td>
                <td>${sevBadge(e.severity)}</td>
                <td><b>${esc(e.title)}</b><div class="mu" style="font-size:12px">${esc(e.summary)}</div></td>
                <td>${esc(e.reason)}<div class="mu" style="font-size:11.5px">From: ${esc(e.l1_analyst)}</div></td>
                <td>${esc(e.status)}</td>
                <td>${esc(e.l2_notes || "-")}</td>
                <td><button class="btn sm pri" data-review-esc="${e.id}">L2 Review</button></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="7" class="mu">No escalations from SOC L1 yet.</td></tr>`);
    $$("[data-review-esc]").forEach((b) => (b.onclick = () => openEscalationReviewModal(Number(b.dataset.reviewEsc))));
  } else {
    $("#tblL1SentEscalations").innerHTML =
      `<tr><th>Code</th><th>Severity</th><th>Item</th><th>Your Reason</th><th>L2 Status</th><th>L2 Feedback</th></tr>` +
      (escData.items || [])
        .map(
          (e) => `<tr>
            <td><b>${esc(e.escalation_code)}</b></td>
            <td>${sevBadge(e.severity)}</td>
            <td>${esc(e.title)}</td>
            <td>${esc(e.reason)}</td>
            <td>${esc(e.status)}</td>
            <td>${esc(e.l2_notes || "Awaiting SOC L2 review")}</td>
          </tr>`
        )
        .join("");
  }

  $("#tblIncidents").innerHTML =
    `<tr><th>ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Assignee</th><th>IPs / Accounts</th><th>Alerts</th><th>Actions</th></tr>` +
    (incData.items.length
      ? incData.items
          .map(
            (i) => `<tr>
              <td><b>${esc(i.incident_code)}</b>${i.escalated_to_l2 ? ' <span class="badge sev-HIGH">L2</span>' : ""}</td>
              <td>${sevBadge(i.severity)}</td>
              <td>${esc(i.title)}<div class="mu" style="font-size:11.5px">Updated: ${esc(i.updated_at)}</div></td>
              <td>${esc(i.status)}</td>
              <td>${esc(i.assigned_to)}</td>
              <td>${esc(i.source_ips.join(", ") || "-")}<div class="mu" style="font-size:11.5px">${esc(i.affected_accounts.join(", ") || "-")}</div></td>
              <td>${i.alert_count}</td>
              <td class="act-col">
                <div class="btn-group">
                  <button class="btn sm pri" data-inc-detail="${i.id}">Investigate</button>
                  <button class="btn sm danger" data-esc-type="incident" data-esc-id="${i.id}" data-esc-label="${esc(i.incident_code)}">Escalate L2</button>
                </div>
              </td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="8" class="mu">No incidents found.</td></tr>`);

  $$("[data-inc-detail]").forEach((b) => (b.onclick = () => openIncidentDetail(Number(b.dataset.incDetail))));
  bindEscalateButtons();
}
$("#btnIncFilter").onclick = loadIncidents;
$("#escStatusFilter").onchange = loadIncidents;

async function openIncidentDetail(id) {
  const inc = await api(`/api/incidents/${id}`);
  openModal(
    `${inc.incident_code} — ${inc.title}`,
    `<div class="bar-row">
       ${sevBadge(inc.severity)}
       <span>Status: <select id="incEditStatus">${["New", "Investigating", "Resolved", "False Positive"].map((s) => `<option ${s === inc.status ? "selected" : ""}>${s}</option>`).join("")}</select></span>
       <span>Assign: <input id="incEditAssign" value="${esc(inc.assigned_to)}" style="width:150px"></span>
       <button class="btn sm pri" id="btnSaveInc">Save</button>
     </div>
     <p class="mu">IPs: ${esc(inc.source_ips.join(", ") || "-")} | Accounts: ${esc(inc.affected_accounts.join(", ") || "-")} | Hosts: ${esc(inc.affected_hosts.join(", ") || "-")}</p>
     <h3>Related Alerts (${inc.alerts.length})</h3>
     <ul>${inc.alerts.map((a) => `<li>${sevBadge(a.severity)} <b>${esc(a.rule_name)}</b> (${esc(a.mitre_technique)}) — ${esc(a.message)}</li>`).join("")}</ul>
     <h3>Investigation Notes (${inc.notes.length})</h3>
     <div class="bar-row"><input id="newNoteText" placeholder="Add investigation note..." style="flex:1"><button class="btn sm pri" id="btnAddNote">Add Note</button></div>
     <ul>${inc.notes.map((n) => `<li><b>${esc(n.author)}</b> (${esc(n.author_role)}, ${esc(n.created_at)}): ${esc(n.note)}</li>`).join("")}</ul>
     <h3>Audit History</h3>
     <ul>${inc.history.map((h) => `<li><small class="mu">${esc(h.created_at)}</small> <b>${esc(h.action)}</b> by ${esc(h.actor)}: ${esc(h.details)}</li>`).join("")}</ul>`
  );
  $("#btnSaveInc").onclick = async () => {
    await api(`/api/incidents/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: $("#incEditStatus").value, assigned_to: $("#incEditAssign").value }),
    });
    openIncidentDetail(id);
    loadIncidents();
  };
  $("#btnAddNote").onclick = async () => {
    if (!$("#newNoteText").value.trim()) return;
    await api(`/api/incidents/${id}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ note: $("#newNoteText").value }),
    });
    openIncidentDetail(id);
  };
}

// --- 5. Attack Timeline ---
async function loadTimeline() {
  const q = new URLSearchParams({
    group_by: $("#tlGroupBy").value,
    ip: $("#tlIp").value.trim(),
    account: $("#tlAcct").value.trim(),
    host: $("#tlHost").value.trim(),
    start_time: $("#tlStart").value.trim(),
    end_time: $("#tlEnd").value.trim(),
  });
  const data = await api("/api/timeline?" + q.toString());
  $("#pageSub").textContent = `${data.total_events} correlated timeline events · ${data.sequences.length} attack sequence(s)`;

  $("#tlSequences").innerHTML = data.sequences.length
    ? `<h3>Detected Multi-Stage Attack Sequences</h3>` +
      data.sequences
        .map(
          (sq) => `<div class="seq-card">
            <div>${sevBadge(sq.severity)} <b>${esc(sq.title)}</b></div>
            <div class="seq-steps">${sq.steps
              .map((st, idx) => `${idx ? '<span class="mu">&rarr;</span>' : ""}<div class="seq-step"><b>${esc(st.stage)}</b><div class="mu">${esc(st.detail)}</div><small class="mu">${esc(st.time)}</small></div>`)
              .join("")}</div>
          </div>`
        )
        .join("")
    : "";

  if (data.group_by !== "chronological" && data.groups.length) {
    $("#tlContent").innerHTML = data.groups
      .slice(0, 20)
      .map(
        (g) => `<div class="p" style="background:var(--p2);margin-top:10px">
          <h2><span>${esc(g.group_type.toUpperCase())}: ${esc(g.group_key)}</span><span class="mu">${g.event_count} events · ${g.alert_count} alert links</span></h2>
          <div class="s"><table><tr><th>Time</th><th>Event</th><th>Account</th><th>Source IP</th><th>Host</th><th>Alerts</th></tr>
            ${g.events
              .slice(-40)
              .map(
                (e) => `<tr><td>${esc(e.time)}</td><td>${e.event_id} ${esc(e.event_name)}</td><td>${esc(e.account)}</td><td>${esc(e.source_ip)}</td><td>${esc(e.host)}</td><td>${e.linked_alerts.map((a) => sevBadge(a.severity) + " " + esc(a.rule_name)).join(" ") || "-"}</td></tr>`
              )
              .join("")}
          </table></div>
        </div>`
      )
      .join("");
  } else {
    $("#tlContent").innerHTML =
      `<div class="s"><table><tr><th>Time</th><th>Event</th><th>Account</th><th>Source IP</th><th>Host</th><th>Correlated Alerts / Incidents</th><th>Raw</th></tr>` +
      data.events
        .slice(-200)
        .reverse()
        .map(
          (e) => `<tr>
            <td>${esc(e.time)}</td>
            <td><b>${e.event_id}</b> ${esc(e.event_name)}</td>
            <td>${esc(e.account)}</td>
            <td>${esc(e.source_ip)}</td>
            <td>${esc(e.host)}</td>
            <td>${e.linked_alerts.map((a) => `${sevBadge(a.severity)} ${esc(a.rule_name)}`).join("<br>") || "-"}</td>
            <td><button class="btn sm" data-raw-tl='${esc(JSON.stringify(e.raw))}'>Raw</button></td>
          </tr>`
        )
        .join("") +
      `</table></div>`;
    $$("[data-raw-tl]").forEach((b) => (b.onclick = () => openModal("Original Event Details", `<pre class="raw">${esc(JSON.stringify(JSON.parse(b.dataset.rawTl), null, 2))}</pre>`)));
  }
}
$("#btnTlFilter").onclick = loadTimeline;

// --- 6. MITRE ATT&CK ---
async function loadMitre() {
  const mx = await api("/api/mitre/matrix");
  $("#pageSub").textContent = `${mx.detected_techniques} of ${mx.total_techniques} mapped techniques observed (${mx.coverage_percent}%)`;
  $("#mitreKpis").innerHTML = `
    <div class="kpi"><b>${mx.detected_techniques}</b><span>Detected Techniques</span></div>
    <div class="kpi"><b>${mx.total_techniques}</b><span>Mapped Techniques</span></div>
    <div class="kpi"><b>${mx.coverage_percent}%</b><span>ATT&amp;CK Coverage</span></div>
  `;
  $("#mitreMatrix").innerHTML = mx.tactics
    .map(
      (tac) => `<div class="tactic-col">
        <h3><span>${esc(tac.tactic)}</span><span class="mu">${tac.total_hits}</span></h3>
        ${tac.techniques
          .map(
            (t) => `<button class="tech-card ${t.detected ? "hit" : ""}" data-mitre-id="${esc(t.id)}">
              <b>${esc(t.id)}</b> — ${esc(t.name)}
              <small>${t.count} detection(s)</small>
            </button>`
          )
          .join("")}
      </div>`
    )
    .join("");
  $$("[data-mitre-id]").forEach((b) => (b.onclick = () => showMitreTechnique(b.dataset.mitreId)));
}

async function showMitreTechnique(tid) {
  const data = await api(`/api/mitre/techniques/${encodeURIComponent(tid)}`);
  const t = data.technique;
  const card = $("#mitreDetailCard");
  card.classList.remove("hide");
  card.innerHTML = `
    <h2>${esc(t.id)} — ${esc(t.name)} (${esc(t.tactic)})</h2>
    <p><b>Description:</b> ${esc(t.description)}</p>
    <p><b>Mitigation:</b> ${esc(t.mitigation)}</p>
    <h3>Associated Alerts (${data.alerts.length})</h3>
    ${
      data.alerts.length
        ? `<div class="s"><table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Source IP</th><th>Account</th><th>Details</th></tr>${data.alerts
            .map((a) => `<tr><td>${esc(a.time)}</td><td>${sevBadge(a.severity)}</td><td>${esc(a.rule_name)}</td><td>${esc(a.source_ip)}</td><td>${esc(a.account)}</td><td>${esc(a.message)}</td></tr>`)
            .join("")}</table></div>`
        : `<div class="mu">No alerts detected for this technique yet.</div>`
    }`;
}

// --- 7. Threat Intelligence ---
async function loadThreatIntel() {
  const data = await api("/api/threat-intel");
  $("#pageSub").textContent = `VirusTotal ${data.virustotal_configured ? "configured" : "not configured (optional)"} · ${data.items.length} cached IP(s)`;
  $("#tblThreatIntel").innerHTML =
    `<tr><th>IP Address</th><th>VT Malicious / Suspicious / Harmless</th><th>Country / Region / City</th><th>ISP / ASN</th><th>Updated</th></tr>` +
    (data.items.length
      ? data.items
          .map((x) => {
            const vt = x.virustotal;
            const g = x.geolocation;
            return `<tr>
              <td><b>${esc(x.ip_address)}</b></td>
              <td>${vt.available ? `<span class="sev-CRITICAL">${vt.malicious}</span> / <span class="sev-HIGH">${vt.suspicious}</span> / <span class="sev-OK">${vt.harmless}</span>` : `<span class="mu">${esc(vt.reason || "Unavailable")}</span>`}</td>
              <td>${esc([g.country, g.region, g.city].filter(Boolean).join(", ") || g.reason || "-")}</td>
              <td>${esc([g.isp, g.asn].filter(Boolean).join(" · ") || "-")}</td>
              <td>${esc(x.updated_at)}</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="mu">No cached lookups yet. Enter an IP above or click Auto-Enrich.</td></tr>`);
}

function renderTiCard(x) {
  const vt = x.virustotal;
  const g = x.geolocation;
  const card = $("#tiResultCard");
  card.classList.remove("hide");
  card.innerHTML = `<div class="two">
    <div class="p" style="background:var(--p2);margin:0">
      <h2>VirusTotal Reputation (${esc(x.ip_address)})</h2>
      ${vt.available ? `<p>Malicious: <b class="sev-CRITICAL">${vt.malicious}</b> · Suspicious: <b class="sev-HIGH">${vt.suspicious}</b> · Harmless: <b class="sev-OK">${vt.harmless}</b> · Reputation: <b>${vt.reputation}</b></p>` : `<p class="mu">${esc(vt.reason)}</p>`}
    </div>
    <div class="p" style="background:var(--p2);margin:0">
      <h2>IP Geolocation &amp; Network</h2>
      <p>Country: <b>${esc(g.country || "-")}</b> · Region: <b>${esc(g.region || "-")}</b> · City: <b>${esc(g.city || "-")}</b><br>
      ISP: <b>${esc(g.isp || "-")}</b> · ASN: <b>${esc(g.asn || "-")}</b> · Network: <b>${esc(g.network || "-")}</b></p>
    </div>
  </div>`;
}

$("#btnTiLookup").onclick = async () => {
  const ip = $("#tiIpInput").value.trim();
  if (!ip) return;
  try {
    const res = await api("/api/threat-intel/lookup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip_address: ip }),
    });
    renderTiCard(res);
    loadThreatIntel();
  } catch (err) {
    showMsg(err.message, true);
  }
};
$("#btnTiEnrich").onclick = async () => {
  showMsg("Enriching top suspicious IPs...");
  const res = await api("/api/threat-intel/enrich-suspicious", { method: "POST" });
  showMsg(`Enriched ${res.enriched} external IP(s).`);
  loadThreatIntel();
};

// --- 8. Asset Inventory ---
async function loadAssets() {
  const q = new URLSearchParams({
    search: $("#assetSearch").value.trim(),
    status: $("#assetStatusFilter").value,
  });
  const data = await api("/api/assets?" + q.toString());
  $("#pageSub").textContent = `${data.total} monitored or observed host(s)`;
  $("#tblAssets").innerHTML =
    `<tr><th>Hostname</th><th>IP Address</th><th>OS</th><th>Status</th><th>Risk Score</th><th>Alerts</th><th>Incidents</th><th>Last Activity</th><th>Action</th></tr>` +
    (data.items.length
      ? data.items
          .map(
            (a) => `<tr>
              <td><b>${esc(a.hostname)}</b></td>
              <td>${esc(a.ip_address)}</td>
              <td>${esc(a.os_name)}</td>
              <td><span class="badge ${a.status === "Online" ? "sev-OK" : a.status === "Offline" ? "sev-CRITICAL" : "sev-LOW"}">${esc(a.status)}</span></td>
              <td><b>${a.risk_score}</b> / 100</td>
              <td>${a.total_alerts}</td>
              <td>${a.total_incidents}</td>
              <td>${esc(a.last_activity)}</td>
              <td><button class="btn sm pri" data-asset-host="${esc(a.hostname)}">History</button></td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="9" class="mu">No hosts observed yet. Ingest logs or register an agent heartbeat.</td></tr>`);
  $$("[data-asset-host]").forEach((b) => (b.onclick = () => showAssetHistory(b.dataset.assetHost)));
}
$("#btnAssetFilter").onclick = loadAssets;

async function showAssetHistory(host) {
  const d = await api(`/api/assets/${encodeURIComponent(host)}`);
  const card = $("#assetDetailCard");
  card.classList.remove("hide");
  card.innerHTML = `<h2>Host Security History: ${esc(d.hostname)} (${esc(d.status)})</h2>
    <p class="mu">IP: ${esc(d.ip_address)} · OS: ${esc(d.os_name)} · Risk Score: ${d.risk_score}/100 · Last Heartbeat: ${esc(d.last_heartbeat || "None")}</p>
    <h3>Alerts (${d.alerts.length})</h3>
    <ul>${d.alerts.slice(0, 10).map((a) => `<li>${sevBadge(a.severity)} ${esc(a.time)} — <b>${esc(a.rule_name)}</b>: ${esc(a.message)}</li>`).join("") || '<li class="mu">No alerts</li>'}</ul>`;
}

$("#btnOpenHeartbeat").onclick = () => {
  openModal(
    "Register Host Agent Heartbeat",
    `<form id="hbForm">
      <label>Hostname</label><input id="hbHost" style="width:100%;margin:4px 0 10px" placeholder="WIN-SRV01" required>
      <label>IP Address</label><input id="hbIp" style="width:100%;margin:4px 0 10px" placeholder="192.168.1.10">
      <label>Operating System</label><input id="hbOs" style="width:100%;margin:4px 0 10px" value="Windows Server 2022">
      <button type="submit" class="btn pri">Send Heartbeat</button>
    </form>`
  );
  $("#hbForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/assets/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostname: $("#hbHost").value, ip_address: $("#hbIp").value || "-", os_name: $("#hbOs").value }),
    });
    closeModal();
    loadAssets();
  };
};

// --- 9. Detection Rules ---
async function loadRules() {
  const data = await api("/api/rules");
  const isL2 = CURRENT_USER?.role === "SOC_L2";
  $("#pageSub").textContent = `${data.total} detection rules (${isL2 ? "L2 Edit Enabled" : "Read-Only for L1"})`;
  $("#tblRules").innerHTML =
    `<tr><th>Rule ID</th><th>Name</th><th>Severity</th><th>MITRE</th><th>Threshold</th><th>Window (s)</th><th>Hits / FP</th><th>Enabled</th><th>Save</th></tr>` +
    data.items
      .map(
        (r) => `<tr>
          <td><code>${esc(r.rule_id)}</code></td>
          <td><b>${esc(r.name)}</b><div class="mu" style="font-size:12px">${esc(r.description)}</div></td>
          <td>${sevBadge(r.severity)}</td>
          <td><code>${esc(r.mitre_technique)}</code></td>
          <td><input type="number" min="1" value="${r.threshold}" data-r-thr="${r.rule_id}" style="width:70px" ${isL2 ? "" : "disabled"}></td>
          <td><input type="number" min="10" value="${r.window_sec}" data-r-win="${r.rule_id}" style="width:80px" ${isL2 ? "" : "disabled"}></td>
          <td>${r.hits} / ${r.false_positives}</td>
          <td><input type="checkbox" data-r-en="${r.rule_id}" ${r.enabled ? "checked" : ""} ${isL2 ? "" : "disabled"}></td>
          <td>${isL2 ? `<button class="btn sm pri" data-r-save="${r.rule_id}">Save</button>` : `<span class="mu">L2</span>`}</td>
        </tr>`
      )
      .join("");
  $$("[data-r-save]").forEach((b) => {
    b.onclick = async () => {
      const id = b.dataset.rSave;
      await api(`/api/rules/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          threshold: Number($(`[data-r-thr="${id}"]`).value),
          window_sec: Number($(`[data-r-win="${id}"]`).value),
          enabled: $(`[data-r-en="${id}"]`).checked,
        }),
      });
      showMsg(`Updated rule ${id}.`);
      loadRules();
    };
  });
}

// --- 10. Security Analytics ---
async function loadAnalytics() {
  const q = new URLSearchParams({
    time_range: $("#anRange").value,
    severity: $("#anSev").value,
    search: $("#anSearch").value.trim(),
  });
  const an = await api("/api/analytics?" + q.toString());
  $("#pageSub").textContent = `${an.summary.total_events} events · ${an.summary.total_alerts} alerts · FP rate ${an.summary.overall_fp_rate}%`;
  renderTrendChart($("#anDaily"), an.daily_trends, "date", "count");
  renderTrendChart($("#anWeekly"), an.weekly_trends, "week", "count");
  renderHeatmap($("#anHeatmap"), an.failure_heatmap);
  renderBars($("#anAttacks"), an.most_common_attacks, "var(--ac)");
  renderBars($("#anHosts"), an.top_targeted_machines, "var(--hi)");
  $("#tblRulePerf").innerHTML =
    `<tr><th>Rule</th><th>Severity</th><th>Enabled</th><th>Hits</th><th>False Positives</th><th>FP Rate</th></tr>` +
    an.rule_performance
      .map((r) => `<tr><td>${esc(r.name)}</td><td>${sevBadge(r.severity)}</td><td>${r.enabled ? "Yes" : "No"}</td><td>${r.hits}</td><td>${r.false_positives}</td><td>${r.false_positive_rate}%</td></tr>`)
      .join("");
}
$("#btnAnApply").onclick = loadAnalytics;

// --- 12. Security Reports ---
async function previewReport() {
  const rt = $("#repType").value;
  const data = await api(`/api/reports/preview?report_type=${encodeURIComponent(rt)}`);
  $("#repPreviewBox").innerHTML = `
    <h3>${esc(data.title)}</h3>
    <p class="mu">Generated: ${esc(data.generated_at)}</p>
    <p>Total Events: <b>${data.summary.total_events}</b> · Total Alerts: <b>${data.summary.total_alerts}</b> · Active Incidents: <b>${data.summary.active_incidents}</b> · Resolved: <b>${data.summary.resolved_incidents}</b></p>
    <h4>Recommended Defensive Actions</h4>
    <ul>${data.recommendations.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>`;
}
$("#btnRepPreview").onclick = previewReport;
$("#btnRepPdf").onclick = () => (window.location.href = `/api/reports/export?report_type=${encodeURIComponent($("#repType").value)}&fmt=pdf`);
$("#btnRepCsv").onclick = () => (window.location.href = `/api/reports/export?report_type=${encodeURIComponent($("#repType").value)}&fmt=csv`);

// --- 13. Settings ---
async function loadSettings() {
  const [sys, prefs, hist] = await Promise.all([
    api("/api/settings/system"),
    api("/api/notifications/settings"),
    api("/api/notifications?limit=40"),
  ]);
  const isL2 = CURRENT_USER?.role === "SOC_L2";
  $("#setBrowser").checked = prefs.browser_enabled;
  $("#setTelegram").checked = prefs.telegram_enabled;
  $("#setEmail").checked = prefs.email_enabled;
  $("#setMinSev").value = prefs.min_severity;
  $("#setCooldown").value = prefs.cooldown_sec;
  $("#btnSaveNotif").disabled = !isL2;
  $("#btnSplunkForward").disabled = !isL2;

  const ints = sys.integrations;
  $("#sysStatusBox").innerHTML = `
    <ul>
      <li>Splunk HEC: <b>${ints.splunk ? "Configured" : "Not configured (optional)"}</b></li>
      <li>VirusTotal API: <b>${ints.virustotal ? "Configured" : "Not configured (optional)"}</b></li>
      <li>Telegram Bot: <b>${ints.telegram ? "Configured" : "Not configured (optional)"}</b></li>
      <li>SMTP Email: <b>${ints.email ? "Configured" : "Not configured (optional)"}</b></li>
      <li>AI LLM Explainer: <b>${ints.ai_explainer ? "Configured" : "Using built-in SOC engine (optional LLM)"}</b></li>
      <li>Sysmon Collector: <b>${esc(sys.sysmon.reason)}</b></li>
    </ul>`;

  $("#tblNotifHistory").innerHTML =
    `<tr><th>Time</th><th>Channel</th><th>Severity</th><th>Title</th><th>Status</th><th>Error</th></tr>` +
    (hist.items.length
      ? hist.items.map((n) => `<tr><td>${esc(n.created_at)}</td><td>${esc(n.channel)}</td><td>${sevBadge(n.severity)}</td><td>${esc(n.title)}</td><td>${esc(n.status)}</td><td>${esc(n.error_message || "-")}</td></tr>`).join("")
      : `<tr><td colspan="6" class="mu">No notifications recorded yet.</td></tr>`);
}

$("#notifSettingsForm").onsubmit = async (e) => {
  e.preventDefault();
  if ($("#setBrowser").checked && window.Notification && Notification.permission === "default") {
    Notification.requestPermission().catch(() => {});
  }
  await api("/api/notifications/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      browser_enabled: $("#setBrowser").checked,
      telegram_enabled: $("#setTelegram").checked,
      email_enabled: $("#setEmail").checked,
      min_severity: $("#setMinSev").value,
      cooldown_sec: Number($("#setCooldown").value || 300),
    }),
  });
  showMsg("Notification settings saved.");
};

$("#btnSplunkForward").onclick = async () => {
  const res = await api("/api/splunk/forward", { method: "POST" });
  showMsg(res.message || res.error || "Splunk forward completed.", !res.ok && !res.skipped);
};

// --- Log Ingestion & Drag-Drop ---
$("#btnIngestDemo").onclick = async () => {
  showMsg("Loading demo attack dataset into SQLite and running detection engine...");
  const res = await api("/api/ingest/demo", { method: "POST" });
  showMsg(`Ingested ${res.events_ingested} demo events (${res.events_new} new) -> ${res.alerts_detected} alerts.`);
  refreshBadges();
  loadPage(CURRENT_PAGE);
};

$("#btnIngestLive").onclick = async () => {
  showMsg("Collecting recent live Windows logs (last 7 days, up to 300 events)...");
  try {
    const res = await api("/api/ingest/live", { method: "POST" });
    const ch = (res.channels_ok || []).join(", ");
    const warn = (res.warnings || []).length ? ` | Note: ${res.warnings.join(" ")}` : "";
    showMsg(`Collected ${res.events_ingested} live events [${ch}] -> ${res.alerts_detected} alerts.${warn}`, Boolean(res.security_denied));
    refreshBadges();
    loadPage(CURRENT_PAGE);
  } catch (err) {
    showMsg(err.message, true);
  }
};

$("#btnClearData").onclick = async () => {
  await api("/api/ingest/clear", { method: "POST" });
  showMsg("Cleared loaded events, alerts, and incidents.");
  refreshBadges();
  loadPage(CURRENT_PAGE);
};

async function uploadLogFile(file) {
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  showMsg(`Uploading & analyzing ${file.name}...`);
  try {
    const res = await api("/api/ingest/upload", { method: "POST", body: fd });
    showMsg(`Parsed ${res.filename} (${res.format}): ${res.events_ingested} events -> ${res.alerts_detected} alerts.`);
    refreshBadges();
    loadPage(CURRENT_PAGE);
  } catch (err) {
    showMsg(err.message, true);
  }
}

$("#btnUploadTrigger").onclick = () => $("#fileInput").click();
$("#fileInput").onchange = (e) => {
  uploadLogFile(e.target.files[0]);
  e.target.value = "";
};

let dragCount = 0;
addEventListener("dragenter", (e) => {
  if (!CURRENT_USER) return;
  e.preventDefault();
  dragCount++;
  $("#dropZone").classList.remove("hide");
});
addEventListener("dragleave", () => {
  if (--dragCount <= 0) {
    dragCount = 0;
    $("#dropZone").classList.add("hide");
  }
});
addEventListener("dragover", (e) => e.preventDefault());
addEventListener("drop", (e) => {
  if (!CURRENT_USER) return;
  e.preventDefault();
  dragCount = 0;
  $("#dropZone").classList.add("hide");
  uploadLogFile(e.dataTransfer.files[0]);
});

$("#btnExportCsv").onclick = () => (window.location.href = "/api/export/alerts.csv");
$("#btnTheme").onclick = () => {
  const r = document.documentElement;
  r.dataset.theme = r.dataset.theme === "light" ? "dark" : "light";
};

async function loadPage(page) {
  if (!CURRENT_USER) return;
  try {
    if (page === "overview") await loadOverview();
    else if (page === "events") await loadEvents();
    else if (page === "alerts") await loadAlerts();
    else if (page === "incidents") await loadIncidents();
    else if (page === "timeline") await loadTimeline();
    else if (page === "mitre") await loadMitre();
    else if (page === "threat-intel") await loadThreatIntel();
    else if (page === "assets") await loadAssets();
    else if (page === "rules") await loadRules();
    else if (page === "analytics") await loadAnalytics();
    else if (page === "reports") await previewReport();
    else if (page === "settings") await loadSettings();
  } catch (err) {
    showMsg(err.message, true);
  }
}

setInterval(refreshBadges, 15000);
checkSession();
