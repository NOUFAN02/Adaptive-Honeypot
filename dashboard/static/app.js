"use strict";

/* Everything shown here can contain attacker-typed text, so the DOM is only
   ever built with textContent / createElement - never innerHTML. */

const SVGNS = "http://www.w3.org/2000/svg";
const LEVELS = ["Observe", "Basic", "Bait", "Deep"];
const TITLES = { overview: "Overview", sessions: "Sessions", geo: "Attackers", attack: "ATT&CK coverage",
  tokens: "Honeytokens", actions: "Deception log" };
let currentTab = "overview";
let selectedSession = null;
let timer = null;

// ---------------------------------------------------------------- helpers

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "style") Object.assign(node.style, v);
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
  return node;
}

function svg(tag, attrs, style) {
  const node = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
  if (style) Object.assign(node.style, style);
  return node;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

async function getJSON(url) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  return res.json();
}

const fmtTime = (t) => (t ? String(t).replace("T", " ").replace(/\.\d+Z?$/, "").replace("Z", "") : "");
const fmtShort = (t) => fmtTime(t).slice(5, 16);          // MM-DD HH:MM
const fmtClockTime = (t) => fmtTime(t).slice(11, 19);     // HH:MM:SS
const fmtNum = (n) => (n === null || n === undefined ? "–" : Number(n).toLocaleString());
const fmtDur = (s) => {
  if (s === null || s === undefined) return "–";
  s = Math.round(s);
  return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
};
const fmtAgo = (t) => {
  if (!t) return "never";
  const s = (Date.now() - Date.parse(String(t).endsWith("Z") ? t : t + "Z")) / 1000;
  if (!Number.isFinite(s)) return fmtTime(t);
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86400)}d ago`;
};
const fmtClock = (s) => { s = Math.floor(s || 0); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
const pretty = (x) => String(x || "").replace(/_/g, " ");
const td = (text, cls, title) => el("td", { class: cls, text: text === null || text === undefined ? "" : String(text), title });
const emptyRow = (tbody, cols, text) => tbody.appendChild(el("tr", {}, el("td", { colspan: cols, class: "empty", text })));

// Status always carries a label, never colour alone.
function statusBadge(label, colour, title) {
  return el("span", { class: "badge", title }, el("span", { class: "dot", style: { background: colour } }), label);
}
function threatBadge(score) {
  score = score || 0;
  const [label, colour] =
    score >= 75 ? ["Critical", "var(--critical)"] :
    score >= 50 ? ["High", "var(--serious)"] :
    score >= 25 ? ["Medium", "var(--warning)"] : ["Low", "var(--good)"];
  return statusBadge(`${score} ${label}`, colour, `Threat score ${score}/100`);
}
function plainBadge(text) { return el("span", { class: "badge plain", text }); }
const modeLabel = (v) => (v === 1 ? "Adaptive" : v === 0 ? "Static" : "–");

// Country shapes and names (Natural Earth, bundled - nothing is fetched from outside).
let worldPromise = null;
function getWorld() {
  if (!worldPromise) worldPromise = getJSON("/world.json").catch(() => ({ width: 1000, height: 400, countries: {} }));
  return worldPromise;
}
const countryName = (world, cc) => (world.countries[cc] ? world.countries[cc].name : cc);

function locationText(s, world) {
  if (s.ip_scope === "private") return "Private network (LAN)";
  const parts = [];
  if (s.country_code) parts.push(`${countryName(world, s.country_code)} (${s.country_code})`);
  if (s.asn) parts.push(`AS${s.asn}${s.as_org ? " " + s.as_org : ""}`);
  if (parts.length) return parts.join(" · ");
  return s.ip_scope === "public" ? "Unknown" : "Not located";
}
function countryCell(s, world) {
  if (s.ip_scope === "private") return el("td", { class: "muted-cell", text: "LAN", title: "Private network address" });
  if (!s.country_code) return el("td", { class: "muted-cell", text: "–" });
  return el("td", { class: "mono", text: s.country_code, title: countryName(world, s.country_code) });
}

function openSession(id) {
  selectedSession = id;
  openTab("sessions");
}

// ---------------------------------------------------------------- tooltip

const tip = document.getElementById("tooltip");
function showTip(evt, value, label, extra) {
  clear(tip);
  tip.appendChild(el("strong", { text: value }));
  tip.appendChild(el("div", { text: label }));
  if (extra) tip.appendChild(el("div", { class: "muted", text: extra }));
  tip.hidden = false;
  const r = evt.target.getBoundingClientRect ? evt.target.getBoundingClientRect() : null;
  const x = evt.clientX || (r ? r.right : 0);
  const y = evt.clientY || (r ? r.top : 0);
  tip.style.left = `${Math.min(x + 14, window.innerWidth - 360)}px`;
  tip.style.top = `${y + 14}px`;
}
function hideTip() { tip.hidden = true; }
function attachTip(node, value, label, extra) {
  node.setAttribute("tabindex", "0");
  node.setAttribute("aria-label", `${label}: ${value}`);
  node.addEventListener("pointermove", (e) => showTip(e, value, label, extra));
  node.addEventListener("pointerleave", hideTip);
  node.addEventListener("focus", (e) => showTip(e, value, label, extra));
  node.addEventListener("blur", hideTip);
}

// ---------------------------------------------------------------- charts

// Horizontal bar: flat at the baseline, 4px rounded data end.
function barPath(x, y, w, h) {
  const r = Math.min(4, w / 2, h / 2);
  if (w <= 0) return "";
  return `M${x},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h - r} Q${x + w},${y + h} ${x + w - r},${y + h} H${x} Z`;
}

/* Single-series horizontal bar list. rows: [{label, value, tip}] */
function hbar(container, rows, colour, emptyText) {
  clear(container);
  if (!rows.length) { container.appendChild(el("p", { class: "empty", text: emptyText || "No data." })); return; }
  const width = container.clientWidth || 480;
  const labelW = Math.min(210, width * 0.42);
  const rowH = 24, barH = 14, valueW = 44;
  const max = Math.max(...rows.map((r) => r.value), 1);
  const plotW = width - labelW - valueW;
  const s = svg("svg", { width, height: rows.length * rowH + 4, role: "img" });

  rows.forEach((r, i) => {
    const y = i * rowH + 5;
    const label = svg("text", { x: labelW - 8, y: y + barH / 2 + 4, "text-anchor": "end" });
    label.textContent = r.label.length > 30 ? r.label.slice(0, 29) + "…" : r.label;
    s.appendChild(label);
    const w = Math.max(2, (r.value / max) * plotW);
    const bar = svg("path", { d: barPath(labelW, y, w, barH), class: "bar" }, { fill: colour });
    attachTip(bar, fmtNum(r.value), r.label, r.tip);
    s.appendChild(bar);
    const v = svg("text", { x: labelW + w + 6, y: y + barH / 2 + 4, class: "value" });
    v.textContent = fmtNum(r.value);
    s.appendChild(v);
  });
  s.appendChild(svg("line", { x1: labelW, x2: labelW, y1: 0, y2: rows.length * rowH + 4, class: "baseline" }));
  container.appendChild(s);
}

/* Two-bar small multiple (adaptive vs static), values labelled on the bars. */
function pairBars(container, title, a, b, unit) {
  const box = el("div", { class: "multiple" }, el("h3", { text: title }));
  const width = Math.max(220, (container.clientWidth || 520) / 2 - 16);
  const labelW = 64, barH = 16, gap = 2, valueW = 52;
  const max = Math.max(a, b, 1);
  const plotW = width - labelW - valueW;
  const s = svg("svg", { width, height: barH * 2 + gap + 4, role: "img" });
  [["Adaptive", a, "var(--series-1)"], ["Static", b, "var(--series-2)"]].forEach(([name, value, colour], i) => {
    const y = i * (barH + gap) + 2;
    const t = svg("text", { x: labelW - 8, y: y + barH / 2 + 4, "text-anchor": "end" });
    t.textContent = name;
    s.appendChild(t);
    const w = Math.max(value > 0 ? 2 : 0, (value / max) * plotW);
    if (w > 0) {
      const bar = svg("path", { d: barPath(labelW, y, w, barH), class: "bar" }, { fill: colour });
      attachTip(bar, `${fmtNum(value)}${unit}`, `${name} - ${title}`);
      s.appendChild(bar);
    }
    const v = svg("text", { x: labelW + w + 6, y: y + barH / 2 + 4, class: "value" });
    v.textContent = `${fmtNum(value)}${unit}`;
    s.appendChild(v);
  });
  s.appendChild(svg("line", { x1: labelW, x2: labelW, y1: 0, y2: barH * 2 + gap + 4, class: "baseline" }));
  box.appendChild(s);
  container.appendChild(box);
}

function legend(container, items) {
  clear(container);
  for (const [label, colour] of items) {
    container.appendChild(el("span", { class: "key" },
      el("span", { class: "swatch", style: { background: colour } }), label));
  }
}

function kpi(label, value, detail, alert) {
  return el("div", { class: alert ? "kpi alert" : "kpi" },
    el("div", { class: "label", text: label }),
    el("div", { class: "value", text: typeof value === "number" ? fmtNum(value) : value }),
    el("div", { class: "detail", text: detail || "" }));
}

// ---------------------------------------------------------------- overview

async function loadOverview() {
  const [d, sessions, tokens, world] = await Promise.all([
    getJSON("/api/overview"), getJSON("/api/sessions"), getJSON("/api/honeytokens"), getWorld()]);
  const t = d.totals;
  const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : "–");

  clear(document.getElementById("tiles")).append(
    kpi("Sessions", t.sessions, `${fmtNum(t.attackers)} unique source IPs`),
    kpi("Successful logins", t.logins, `${pct(t.logins, t.sessions)} of sessions`),
    kpi("Commands", t.commands, `${fmtNum(t.downloads)} downloads captured`),
    kpi("Deception actions", d.deception_actions, "traps deployed"),
    kpi("Bait opened", d.honeytokens.accessed, `of ${fmtNum(d.honeytokens.issued)} honeytokens issued`),
    kpi("Honeytokens used", d.honeytokens.used, `${fmtNum(d.honeytokens.used_elsewhere)} in a later session`, d.honeytokens.used > 0),
  );

  // Adaptive vs static
  legend(document.getElementById("cmp-legend"), [["Adaptive", "var(--series-1)"], ["Static (plain Cowrie)", "var(--series-2)"]]);
  const c = d.comparison;
  const cmp = clear(document.getElementById("comparison"));
  pairBars(cmp, "Commands / session", c.adaptive.avg_commands, c.static.avg_commands, "");
  pairBars(cmp, "Session length", c.adaptive.avg_duration, c.static.avg_duration, "s");
  pairBars(cmp, "Techniques revealed / session", c.adaptive.avg_ttps, c.static.avg_ttps, "");
  pairBars(cmp, "Sessions opening bait", c.adaptive.bait_rate, c.static.bait_rate, "%");
  const meta = clear(document.getElementById("cmp-meta"));
  meta.append(`n = ${c.adaptive.sessions} / ${c.static.sessions}`);
  if (Math.min(c.adaptive.sessions, c.static.sessions) < 10) {
    meta.append(statusBadge("Low sample", "var(--warning)",
      "Fewer than 10 sessions in a group. Run in \"ab\" mode to collect a fair comparison."));
  }

  hbar(document.getElementById("behaviours"),
    d.behaviours.map((b) => ({ label: b.behaviour, value: b.hits, tip: `${b.category} · ${b.sessions} sessions` })),
    "var(--series-1)", "No commands classified yet.");
  hbar(document.getElementById("intents"),
    d.intents.map((i) => ({ label: i.intent, value: i.sessions, tip: "sessions" })),
    "var(--series-1)", "No sessions profiled yet.");

  // Highest-threat sessions
  const top = clear(document.querySelector("#top-sessions tbody"));
  const ranked = sessions.filter((s) => s.threat_score > 0)
    .sort((a, b) => b.threat_score - a.threat_score || String(b.start_time).localeCompare(a.start_time)).slice(0, 8);
  if (!ranked.length) emptyRow(top, 5, "No scored sessions.");
  for (const s of ranked) {
    const row = el("tr", { class: "clickable", tabindex: "0", title: "Open session" },
      td(fmtShort(s.start_time), "mono nowrap"),
      el("td", { class: "mono nowrap" }, s.src_ip, s.country_code ? el("span", { class: "muted", text: ` ${s.country_code}` }) : null),
      td(s.intent || "–"),
      td(fmtNum(s.command_count), "num"),
      el("td", { class: "num" }, threatBadge(s.threat_score)));
    row.addEventListener("click", () => openSession(s.session_id));
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") openSession(s.session_id); });
    top.appendChild(row);
  }

  // Honeytoken reuse
  const used = tokens.filter((x) => x.used).sort((a, b) => String(b.used_at).localeCompare(a.used_at));
  document.getElementById("reuse-meta").textContent = `${used.length} event${used.length === 1 ? "" : "s"}`;
  const body = clear(document.querySelector("#used-tokens tbody"));
  if (!used.length) emptyRow(body, 5, "No honeytoken reuse detected.");
  for (const tk of used.slice(0, 10)) {
    body.appendChild(el("tr", {},
      td(fmtShort(tk.used_at), "mono nowrap"),
      el("td", {}, statusBadge(pretty(tk.token_type), "var(--critical)")),
      td(`${tk.src_ip} · ${tk.session_id}`, "mono nowrap"),
      el("td", { class: "mono nowrap" }, `${tk.used_ip} · ${tk.used_session}`,
        tk.used_session !== tk.session_id ? el("span", { class: "chip", style: { marginLeft: "6px" }, text: "new session" }) : null),
      td(tk.used_context || "", "mono wrap")));
  }
}

// ---------------------------------------------------------------- sessions

const sessionFilters = {
  all: () => true,
  login: (s) => s.login_success,
  high: (s) => (s.threat_score || 0) >= 50,
  bait: (s) => s.baits_accessed > 0,
  tokens: (s) => s.honeytokens_used > 0,
};

async function loadSessions() {
  const [list, world] = await Promise.all([getJSON("/api/sessions"), getWorld()]);
  const q = document.getElementById("session-filter").value.trim().toLowerCase();
  const view = sessionFilters[document.getElementById("session-view").value] || sessionFilters.all;
  const shown = list.filter((s) => view(s) && (!q || [s.src_ip, s.session_id, s.intent, s.stage, s.country_code,
    s.country_code ? countryName(world, s.country_code) : "", s.as_org, s.username]
    .some((v) => v && String(v).toLowerCase().includes(q))));
  document.getElementById("session-count").textContent = `${shown.length} of ${list.length}`;

  const body = clear(document.querySelector("#sessions-table tbody"));
  if (!shown.length) emptyRow(body, 10, list.length ? "No sessions match the filter." : "No sessions recorded yet.");
  for (const s of shown) {
    const row = el("tr", { class: s.session_id === selectedSession ? "clickable selected" : "clickable", tabindex: "0" },
      td(fmtShort(s.start_time), "mono nowrap"),
      td(s.src_ip, "mono"),
      countryCell(s, world),
      td(modeLabel(s.adaptive_enabled)),
      td(s.intent || "–"),
      td(s.stage || "–", "opt"),
      td(fmtNum(s.command_count), "num"),
      el("td", { class: "num" }, threatBadge(s.threat_score)),
      td(fmtNum(s.baits_accessed), "num"),
      td(fmtNum(s.honeytokens_used), "num"));
    const open = () => { selectedSession = s.session_id; loadSessions(); loadSessionDetail(s.session_id); };
    row.addEventListener("click", open);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    body.appendChild(row);
  }
  if (!selectedSession && shown.length) { selectedSession = shown[0].session_id; loadSessions(); }
}

function eventRow(time, kind, cls, ...content) {
  return el("li", {}, el("span", { class: "t", text: fmtClockTime(time) }),
    el("span", { class: `chip k ${cls || ""}`, text: kind }), el("div", { class: "x" }, ...content));
}

async function loadSessionDetail(id) {
  const [d, world] = await Promise.all([getJSON(`/api/session?id=${encodeURIComponent(id)}`), getWorld()]);
  const box = clear(document.getElementById("session-detail"));
  if (d.error) { box.appendChild(el("div", { class: "card-body" }, el("p", { class: "empty", text: "Session not found." }))); return; }
  const s = d.session;

  box.appendChild(el("div", { class: "detail-head" },
    el("div", { class: "section-label", text: "Session" }),
    el("div", { class: "id mono", text: s.session_id }),
    el("div", { class: "crumb", text: `${s.src_ip} · ${fmtTime(s.start_time)} UTC · ${fmtDur(s.duration_seconds)}` }),
    el("div", { class: "row" },
      threatBadge(s.threat_score),
      plainBadge(`Level: ${LEVELS[s.engagement_level || 0]}`),
      plainBadge(modeLabel(s.adaptive_enabled) === "–" ? "Mode unknown" : modeLabel(s.adaptive_enabled)),
      s.command_count || d.recorded
        ? el("button", { type: "button", class: "btn primary small", onclick: () => openReplay(s) },
            d.recorded ? "▶ Replay" : "▶ Replay commands")
        : null)));

  const kv = el("dl", { class: "kv" });
  const add = (k, v) => { if (v !== null && v !== undefined && v !== "") kv.append(el("dt", { text: k }), el("dd", { text: String(v) })); };
  add("Origin", locationText(s, world));
  add("SSH client", s.client_version);
  add("Credentials", s.login_success ? `${s.username} / ${s.password}` : `Failed (${s.failed_logins} attempts)`);
  add("Intent", s.intent);
  add("Furthest stage", s.stage);
  add("Commands", s.command_count);
  add("Downloads", s.downloads || null);
  add("Traps / bait", `${fmtNum(s.deception_actions)} deployed · ${fmtNum(s.baits_accessed)} opened`);
  if (d.same_ip_sessions.length) add("Same source", `${d.same_ip_sessions.length} other session(s)`);
  box.appendChild(el("div", { class: "detail-section" }, el("div", { class: "section-label", text: "Profile" }), kv));

  if (d.honeytokens.length) {
    const ul = el("ul", { class: "events" });
    for (const tk of d.honeytokens) {
      const [kind, cls] = tk.used ? ["Used", "crit"] : tk.accessed ? ["Opened", "dec"] : ["Planted", ""];
      ul.appendChild(el("li", {},
        el("span", { class: "t", text: "" }), el("span", { class: `chip k ${cls}`, text: kind }),
        el("div", { class: "x" }, el("strong", { text: pretty(tk.token_type) }), " ", el("code", { text: tk.value }),
          el("div", { class: "muted", text: tk.location }),
          tk.used ? el("div", { class: "muted", text: `Used by ${tk.used_ip} (${tk.used_session}): ${tk.used_context}` }) : null)));
    }
    box.appendChild(el("div", { class: "detail-section" }, el("div", { class: "section-label", text: "Honeytokens" }), ul));
  }

  const ul = el("ul", { class: "events" });
  for (const ev of d.timeline) {
    if (ev.type === "cowrie.command.input") {
      const tags = el("div", { class: "tags" });
      for (const a of ev.analysis || []) {
        if (a.behaviour_key === "unclassified") continue;
        const tag = el("span", { class: "tag" }, el("strong", { text: a.mitre_technique_id || a.behaviour }),
          ` ${a.mitre_technique_id ? a.behaviour : ""} · ${a.confidence}`);
        tag.title = `${a.explanation}${a.mitre_technique_name ? " - " + a.mitre_technique_name : ""}${a.mitre_tactic ? " (" + a.mitre_tactic + ")" : ""}`;
        tags.appendChild(tag);
      }
      ul.appendChild(eventRow(ev.time, "Cmd", "cmd", el("span", { class: "mono", text: ev.command }), tags.childNodes.length ? tags : null));
    } else if (ev.type === "cowrie.deception.action") {
      ul.appendChild(eventRow(ev.time, "Trap", "dec",
        ev.action === "level_change" ? `Engagement level → ${ev.target}` : `${pretty(ev.action)}: `,
        ev.action === "level_change" ? null : el("span", { class: "mono", text: ev.target })));
    } else if (ev.type.startsWith("cowrie.login")) {
      const ok = ev.type.endsWith("success");
      ul.appendChild(eventRow(ev.time, ok ? "Login" : "Auth fail", ok ? "" : "",
        el("span", { class: "mono", text: `${ev.username} / ${ev.password}` })));
    } else if (ev.type === "cowrie.session.file_download") {
      ul.appendChild(eventRow(ev.time, "Download", "crit", el("span", { class: "mono", text: ev.url || "" }),
        el("div", { class: "muted mono", text: `sha256 ${ev.shasum || ""}` })));
    } else if (ev.type === "cowrie.command.failed") {
      ul.appendChild(eventRow(ev.time, "Error", "", el("span", { class: "muted", text: "command not found" })));
    } else {
      const text = { "cowrie.session.connect": "Connected", "cowrie.session.closed": "Disconnected",
        "cowrie.client.version": `Client ${ev.version || ""}`, "cowrie.deception.session": "Deception engine attached",
        "cowrie.direct-tcpip.request": `Tunnel request → ${ev.target || ""}` }[ev.type] || ev.type;
      ul.appendChild(eventRow(ev.time, "Session", "", el("span", { class: "muted", text })));
    }
  }
  box.appendChild(el("div", { class: "detail-section" },
    el("div", { class: "section-label", text: `Event log · ${d.timeline.length}` }), ul));
}

// ---------------------------------------------------------------- ATT&CK

async function loadAttack() {
  const cols = await getJSON("/api/attack");
  const all = cols.flatMap((c) => c.techniques);
  const seen = new Set(all.filter((t) => t.hits).map((t) => t.technique_id));
  const total = new Set(all.map((t) => t.technique_id));
  document.getElementById("attack-meta").textContent = `${seen.size} of ${total.size} detectable techniques observed`;
  const max = Math.max(1, ...all.map((t) => t.hits));
  const step = (hits) => (hits === 0 ? 0 : 1 + Math.min(6, Math.floor((hits / max) * 6.999)));
  legend(document.getElementById("attack-legend"),
    [["Not observed", "var(--seq-0)"], ["Observed", "var(--seq-2)"], ["Most observed", "var(--seq-7)"]]);
  const box = clear(document.getElementById("attack"));
  for (const col of cols) {
    const c = el("div", { class: "col" }, el("h3", { text: col.tactic }));
    for (const t of col.techniques) {
      const cell = el("div", { class: `cell s${step(t.hits)}` },
        el("span", { class: "hits", text: t.hits ? fmtNum(t.hits) : "" }),
        el("div", { class: "id", text: t.technique_id }),
        el("div", { text: t.technique_name }));
      attachTip(cell, `${fmtNum(t.hits)} detections`, `${t.technique_id} ${t.technique_name}`,
        `${t.behaviour} · ${t.sessions} session(s)`);
      c.appendChild(cell);
    }
    box.appendChild(c);
  }
}

// ---------------------------------------------------------------- tokens & actions

async function loadTokens() {
  const list = await getJSON("/api/honeytokens");
  const used = list.filter((t) => t.used).length, opened = list.filter((t) => t.accessed).length;
  document.getElementById("tokens-meta").textContent = `${list.length} issued · ${opened} opened · ${used} used`;
  const body = clear(document.querySelector("#tokens-table tbody"));
  if (!list.length) emptyRow(body, 7, "No honeytokens issued yet.");
  for (const t of list) {
    const status = t.used ? statusBadge("Used", "var(--critical)")
      : t.accessed ? statusBadge("Opened", "var(--serious)") : plainBadge("Planted");
    body.appendChild(el("tr", {},
      el("td", {}, status),
      td(pretty(t.token_type), "nowrap"),
      td(t.value, "mono wrap"),
      td(t.location, "mono wrap"),
      td(`${t.src_ip} · ${t.session_id}`, "mono nowrap"),
      td(t.used ? `${t.used_ip} · ${t.used_session}` : "", "mono nowrap"),
      td(t.used_context || "", "mono wrap")));
  }
}

async function loadActions() {
  const list = await getJSON("/api/actions");
  document.getElementById("actions-meta").textContent = `latest ${list.length}`;
  const body = clear(document.querySelector("#actions-table tbody"));
  if (!list.length) emptyRow(body, 6, "No deception actions yet.");
  for (const a of list) {
    body.appendChild(el("tr", {},
      td(fmtTime(a.timestamp).slice(5, 19), "mono nowrap"),
      td(a.src_ip, "mono"),
      el("td", {}, plainBadge(`L${a.engagement_level || 0} ${LEVELS[a.engagement_level || 0]}`)),
      td(pretty(a.action), "nowrap"),
      td(a.target, "mono wrap"),
      td(a.trigger_command || "", "mono wrap")));
  }
}

// ---------------------------------------------------------------- attackers (map)

async function loadGeo() {
  const [d, world] = await Promise.all([getJSON("/api/geo"), getWorld()]);
  const sum = (k) => d.countries.reduce((n, c) => n + (c[k] || 0), 0);
  clear(document.getElementById("geo-tiles")).append(
    kpi("Countries", d.countries.length, "with at least one session"),
    kpi("Networks", d.networks.length >= 15 ? "15+" : d.networks.length, "autonomous systems"),
    kpi("Located sessions", sum("sessions"), `${fmtNum(sum("attackers"))} public source IPs`),
    kpi("LAN sessions", d.unplaced.private, "private / lab addresses, not mapped"),
  );

  const box = clear(document.getElementById("geo-map"));
  const hits = new Set(d.countries.map((c) => c.country_code));
  const map = svg("svg", { viewBox: `0 0 ${world.width} ${world.height}`, class: "map", role: "img",
    "aria-label": `Map of attack sources: ${d.countries.length} countries` });
  for (const [cc, c] of Object.entries(world.countries)) {
    if (c.d) map.appendChild(svg("path", { d: c.d, class: hits.has(cc) ? "land hit" : "land" }));
  }
  const max = Math.max(1, ...d.countries.map((c) => c.sessions));
  // Largest first, so small circles stay on top and can be hovered.
  for (const c of d.countries) {
    const g = world.countries[c.country_code];
    if (!g) continue;
    const dot = svg("circle", { cx: g.x, cy: g.y, r: (3 + Math.sqrt(c.sessions / max) * 22).toFixed(1), class: "bubble" });
    attachTip(dot, `${fmtNum(c.sessions)} session${c.sessions === 1 ? "" : "s"}`, `${g.name} (${c.country_code})`,
      `${fmtNum(c.attackers)} IP(s) · ${fmtNum(c.logins)} logins · ${fmtNum(c.commands)} commands · max threat ${c.max_threat}`);
    map.appendChild(dot);
  }
  box.appendChild(map);

  const note = clear(document.getElementById("geo-note"));
  if (!d.geoip_loaded) {
    note.append("GeoIP data not installed. Run ", el("code", { text: "python3 -m backend.geoip --update" }), " and restart.");
  } else {
    if (d.unplaced.unknown) note.append(`${fmtNum(d.unplaced.unknown)} session(s) not located. `);
    note.append(`Offline lookup · ${d.geoip_version} · `,
      el("a", { href: "https://db-ip.com", target: "_blank", rel: "noopener noreferrer", text: "IP geolocation by DB-IP" }),
      " (CC BY 4.0) · Map: Natural Earth");
  }

  hbar(document.getElementById("geo-countries"),
    d.countries.slice(0, 15).map((c) => ({ label: `${countryName(world, c.country_code)} (${c.country_code})`, value: c.sessions,
      tip: `${c.attackers} IP(s) · average threat ${c.avg_threat}` })), "var(--series-1)", "No located sessions.");
  hbar(document.getElementById("geo-networks"),
    d.networks.map((n) => ({ label: `AS${n.asn} ${n.as_org || ""}`.trim(), value: n.sessions,
      tip: `${n.attackers} IP(s) · ${n.countries || ""}` })), "var(--series-1)", "No located sessions.");
}

// ---------------------------------------------------------------- session replay

/* A small terminal emulator: enough of VT100 for what Cowrie sends (line
   editing in insert mode, cursor moves, erase). Colours are ignored. Output
   is written with textContent only. */
class Terminal {
  constructor() { this.reset(); }
  reset() { this.lines = [""]; this.row = 0; this.col = 0; this.top = 0; this.insert = false; this.pending = ""; }

  setLine(text) { this.lines[this.row] = text; }
  line() { const l = this.lines[this.row]; return l.length < this.col ? l + " ".repeat(this.col - l.length) : l; }
  down(n) {
    this.row += n;
    while (this.lines.length <= this.row) this.lines.push("");
    if (this.lines.length > 3000) { const cut = 1000; this.lines.splice(0, cut); this.row -= cut; this.top = Math.max(0, this.top - cut); }
    this.top = Math.max(this.top, this.lines.length - 24);
  }
  put(ch) {
    const l = this.line();
    this.setLine(l.slice(0, this.col) + ch + l.slice(this.col + (this.insert ? 0 : 1)));
    this.col += 1;
  }

  feed(text) {
    text = this.pending + text;
    this.pending = "";
    let i = 0;
    while (i < text.length) {
      const ch = text[i];
      if (ch === "\x1b") {
        const rest = text.slice(i);
        let m = /^\x1b\[([0-9;?]*)[ -\/]*([@-~])/.exec(rest);
        if (m) { this.csi(m[1], m[2]); i += m[0].length; continue; }
        m = /^\x1b\][^\x07\x1b]*(\x07|\x1b\\)/.exec(rest);
        if (m) { i += m[0].length; continue; }
        if (/^\x1b(\[[0-9;?]*[ -\/]*|\][^\x07\x1b]*)?$/.test(rest) && rest.length < 64) { this.pending = rest; return; }
        i += 2;
        continue;
      }
      if (ch === "\r") this.col = 0;
      else if (ch === "\n") { this.down(1); this.col = 0; }
      else if (ch === "\b") this.col = Math.max(0, this.col - 1);
      else if (ch === "\t") { const to = (Math.floor(this.col / 8) + 1) * 8; while (this.col < to) this.put(" "); }
      else if (ch >= " " || ch > "\x7f") this.put(ch);
      i += 1;
    }
  }

  csi(params, final) {
    const nums = params.replace("?", "").split(";").map((x) => parseInt(x, 10));
    const n = Number.isFinite(nums[0]) && nums[0] > 0 ? nums[0] : 1;
    const raw = Number.isFinite(nums[0]) ? nums[0] : 0;
    const l = this.line();
    switch (final) {
      case "h": case "l": if (params === "4") this.insert = final === "h"; break;
      case "D": this.col = Math.max(0, this.col - n); break;
      case "C": this.col += n; break;
      case "G": this.col = n - 1; break;
      case "A": this.row = Math.max(this.top, this.row - n); break;
      case "B": this.down(n); break;
      case "P": this.setLine(l.slice(0, this.col) + l.slice(this.col + n)); break;
      case "@": this.setLine(l.slice(0, this.col) + " ".repeat(n) + l.slice(this.col)); break;
      case "X": this.setLine(l.slice(0, this.col) + " ".repeat(n) + l.slice(this.col + n)); break;
      case "K":
        if (raw === 0) this.setLine(l.slice(0, this.col));
        else if (raw === 1) this.setLine(" ".repeat(this.col) + l.slice(this.col));
        else this.setLine("");
        break;
      case "J":
        if (raw === 2 || raw === 3) { this.lines = [""]; this.row = 0; this.col = 0; this.top = 0; }
        else if (raw === 0) { this.setLine(l.slice(0, this.col)); this.lines.length = this.row + 1; }
        break;
      case "H": case "f": {
        const r = Number.isFinite(nums[0]) && nums[0] > 0 ? nums[0] : 1;
        const c = Number.isFinite(nums[1]) && nums[1] > 0 ? nums[1] : 1;
        this.row = this.top; this.down(r - 1); this.col = c - 1;
        break;
      }
      default: break;   // colours (m) and anything else: ignored
    }
  }

  render(pre) {
    clear(pre);
    const l = this.line();
    pre.append(
      this.lines.slice(0, this.row).map((x) => x + "\n").join("") + l.slice(0, this.col),
      el("span", { class: "cursor", text: l[this.col] || " " }),
      l.slice(this.col + 1) + this.lines.slice(this.row + 1).map((x) => "\n" + x).join(""));
    pre.scrollTop = pre.scrollHeight;
  }
}

const player = { frames: [], times: [], i: 0, playing: false, timer: null, term: new Terminal() };
const R = (id) => document.getElementById(id);

function replayShow() {
  player.term.render(R("replay-term"));
  const total = player.times.length ? player.times[player.times.length - 1] : 0;
  R("replay-seek").value = String(player.i);
  R("replay-time").textContent = `${fmtClock(player.i ? player.times[player.i - 1] : 0)} / ${fmtClock(total)}`;
}

function replaySetPlaying(on) {
  player.playing = on;
  clearTimeout(player.timer);
  R("replay-play").textContent = on ? "Pause" : player.i >= player.frames.length && player.frames.length ? "Replay" : "Play";
  if (on) player.timer = setTimeout(replayStep, 0);
}

function replayStep() {
  if (!player.playing) return;
  if (player.i >= player.frames.length) { replaySetPlaying(false); return; }
  player.term.feed(player.frames[player.i][1]);
  player.i += 1;
  replayShow();
  if (player.i >= player.frames.length) { replaySetPlaying(false); return; }
  let wait = player.frames[player.i][0];
  if (R("replay-skip").checked) wait = Math.min(wait, 1.0);
  player.timer = setTimeout(replayStep, (wait * 1000) / Number(R("replay-speed").value));
}

function replaySeek(index) {
  clearTimeout(player.timer);
  player.term.reset();
  for (let k = 0; k < index; k++) player.term.feed(player.frames[k][1]);
  player.i = index;
  replayShow();
  if (player.playing) replaySetPlaying(true);
  else replaySetPlaying(false);
}

async function openReplay(s) {
  const dialog = R("replay");
  replaySetPlaying(false);
  player.frames = []; player.times = []; player.i = 0; player.term.reset();
  R("replay-title").textContent = "Session replay";
  R("replay-sub").textContent = `${s.session_id} · ${s.src_ip} · ${fmtTime(s.start_time)} UTC · ${fmtDur(s.duration_seconds)}`;
  R("replay-note").textContent = "Loading…";
  replayShow();
  if (!dialog.open) dialog.showModal();

  let d;
  try { d = await getJSON(`/api/replay?id=${encodeURIComponent(s.session_id)}`); }
  catch (e) { R("replay-note").textContent = `Could not load the replay: ${e.message}`; return; }

  player.frames = d.frames;
  let t = 0;
  player.times = d.frames.map((f) => (t += f[0]));
  R("replay-seek").max = String(d.frames.length);
  R("replay-note").textContent =
    d.source === "recording" ? "Source: Cowrie TTY recording · idle gaps capped at 1s when Skip idle is on"
      : d.source === "commands"
        ? (d.recorded && d.missing.length ? "Source: command log · TTY recording file missing from Honeypot/var/lib/cowrie/tty/"
            : "Source: command log · no TTY recording (written when the session ends; older sessions need a collector --rebuild)")
        : "No commands to replay.";
  replayShow();
  if (player.frames.length) replaySetPlaying(true);
}

R("replay-play").addEventListener("click", () => {
  if (player.playing) { replaySetPlaying(false); return; }
  if (player.i >= player.frames.length) replaySeek(0);
  replaySetPlaying(true);
});
R("replay-seek").addEventListener("input", (e) => replaySeek(Number(e.target.value)));
R("replay-close").addEventListener("click", () => R("replay").close());
R("replay").addEventListener("close", () => replaySetPlaying(false));

// ---------------------------------------------------------------- shell

const loaders = { overview: loadOverview, sessions: loadSessions, geo: loadGeo, attack: loadAttack, tokens: loadTokens, actions: loadActions };

async function loadMeta() {
  const m = await getJSON("/api/meta");
  const live = m.active > 0;
  document.getElementById("subtitle").textContent =
    `Last attacker activity ${m.last_seen ? `${fmtAgo(m.last_seen)} (${fmtTime(m.last_seen)} UTC)` : "none yet"}`;
  document.getElementById("nav-sessions").textContent = m.sessions ? fmtNum(m.sessions) : "";
  document.getElementById("nav-tokens").textContent = m.tokens_used ? fmtNum(m.tokens_used) : "";
  document.getElementById("nav-actions").textContent = m.actions ? fmtNum(m.actions) : "";

  const status = clear(document.getElementById("status"));
  const row = (k, ...v) => status.append(el("dt", { text: k }), el("dd", {}, ...v));
  row("Activity", el("span", { class: "pulse", style: { background: live ? "var(--good)" : "var(--axis)" } }),
    live ? `${m.active} active` : "idle");
  row("Mode", m.mode);
  row("Database", el("span", { class: "mono", text: m.database, title: m.database }));
  row("ATT&CK", m.mitre_loaded ? `${fmtNum(m.mitre_techniques)} techniques` : "not loaded");
  row("GeoIP", m.geoip ? m.geoip.replace("DB-IP lite ", "DB-IP ") : "not installed");
}

async function refresh() {
  try {
    await loadMeta();
    await loaders[currentTab]();
    if (currentTab === "sessions" && selectedSession) await loadSessionDetail(selectedSession);
    document.getElementById("updated").textContent = `Updated ${new Date().toLocaleTimeString([], { hour12: false })}`;
  } catch (e) {
    document.getElementById("subtitle").textContent = `Could not load data: ${e.message}`;
  }
}

function openTab(name) {
  if (!loaders[name]) name = "overview";
  document.querySelectorAll(".nav button").forEach((x) => x.setAttribute("aria-selected", String(x.dataset.tab === name)));
  currentTab = name;
  document.getElementById("page-title").textContent = TITLES[name];
  document.querySelectorAll(".tab").forEach((s) => { s.hidden = s.id !== `tab-${currentTab}`; });
  if (location.hash !== `#${name}`) history.replaceState(null, "", `#${name}`);
  refresh();
}
document.querySelectorAll(".nav button").forEach((b) => b.addEventListener("click", () => openTab(b.dataset.tab)));

document.getElementById("session-filter").addEventListener("input", () => loadSessions());
document.getElementById("session-view").addEventListener("change", () => loadSessions());

document.getElementById("theme").addEventListener("click", () => {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === "dark"
    : window.matchMedia("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = dark ? "light" : "dark";
  localStorage.setItem("acd-theme", root.dataset.theme);
  refresh();
});
if (localStorage.getItem("acd-theme")) document.documentElement.dataset.theme = localStorage.getItem("acd-theme");

function schedule() {
  clearInterval(timer);
  if (document.getElementById("autorefresh").checked) timer = setInterval(refresh, 5000);
}
document.getElementById("autorefresh").addEventListener("change", schedule);
window.addEventListener("resize", () => { if (currentTab === "overview") loadOverview(); if (currentTab === "geo") loadGeo(); });

openTab(location.hash.slice(1) || "overview");
schedule();
