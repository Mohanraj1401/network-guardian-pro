"use strict";

const content = document.querySelector("#content");
const feedback = document.querySelector("#feedback");
const monitorStatus = document.querySelector("#monitor-status");
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const hosted = document.querySelector('meta[name="guardian-hosted"]').content === "1";
const screens = {
  overview: ["Overview", hosted ? "Network activity from your connected collector" : "Network activity on this computer"],
  connections: ["Live connections", "See which programs are using the network and where they connect."],
  processes: ["Apps and processes", "See the programs using the network and their recent connections."],
  reputation: ["Check an IP address", "See whether other people have reported a public IP address to AbuseIPDB."],
  alerts: ["Security alerts", "See what triggered each alert and record what you find."],
  dns: ["Domain lookups", "Find the IP addresses for a domain name and review recent DNS activity."],
  anomaly: ["Unusual activity", "See when this computer’s network activity differs from its recent pattern."],
  reports: ["Reports", "Export stored observations and security alerts"],
  settings: ["Settings", "Monitoring, detection and retention configuration"],
  profile: ["My account", "Your sign-in details and collector connection"],
  about: ["Help", "Using Network Guardian PRO"],
};
const alertNames = {
  blocklist_match: "IP address on your watch list",
  ip_reputation: "IP address with abuse reports",
  watched_remote_port: "Connection to a watched port",
  unexpected_listener: "Program listening on an unexpected port",
  unusual_outbound_port: "Possible outgoing connection to an unusual port",
  repeated_syn_observations: "Repeated connection attempts",
  connection_volume: "Many connections from one program",
  isolation_forest: "Activity differs from the recent pattern",
  dns_long_label: "Unusually long part of a domain name",
  dns_repetition: "Repeated lookups for the same domain",
};
let route = "";
let revision = 0;
let charts = [];
let pidContext = null;
let refreshList = null;
let polling = false;

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value !== undefined) element.textContent = value;
  if (className) element.className = className;
  return element;
}

function panel(title, ...children) {
  const element = node("article", undefined, "panel");
  if (title) element.append(node("h2", title));
  element.append(...children);
  return element;
}

function routeLink(path, label) {
  const link = node("a", label);
  link.href = "#" + path;
  return link;
}

function alertStatus(status) {
  return { open: "Needs review", investigated: "Investigated", resolved: "Resolved" }[status] ?? status;
}

function control(tag, name, value, label) {
  const element = node(tag);
  element.name = name;
  element.value = value;
  element.setAttribute("aria-label", label);
  const wrapper = node("label", label);
  wrapper.append(element);
  return [wrapper, element];
}

function selectInput(name, label, choices) {
  const [wrapper, element] = control("select", name, "", label);
  for (const [value, text] of choices) {
    const option = node("option", text);
    option.value = value;
    element.append(option);
  }
  return [wrapper, element];
}

function button(label, action) {
  const element = node("button", label);
  element.type = "button";
  element.addEventListener("click", () => attempt(element, action));
  return element;
}

function showFeedback(message = "", error = false) {
  feedback.hidden = !message;
  feedback.textContent = message;
  feedback.className = error ? "error" : "active-label";
}

async function attempt(element, action) {
  const version = revision;
  element.disabled = true;
  showFeedback();
  try {
    await action();
  } catch (error) {
    if (version === revision) showFeedback(error.message, true);
  } finally {
    element.disabled = false;
  }
}

async function request(path, method = "GET", data) {
  const options = { method, credentials: "same-origin" };
  if (method !== "GET") options.headers = { "X-CSRF-Token": csrf };
  if (data !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  const response = await fetch("/api" + path, options);
  if (response.status === 401) {
    location.assign("/login");
    throw new Error("Sign in to continue.");
  }
  if (!response.ok) {
    const detail = await response.json().catch(() => ({}));
    throw new Error(detail.error || "Request failed.");
  }
  return response.status === 204 ? null : response.json();
}

function stamp(value) {
  return value == null ? "—" : new Date(value * 1000).toLocaleString();
}

function severity(value) {
  return node("span", value, "badge " + value.toLowerCase());
}

function table(columns, items, empty = "No matching records.") {
  if (!items.length) return node("p", empty, "hint");
  const scroll = node("div", undefined, "scroll");
  const element = node("table");
  const head = element.createTHead().insertRow();
  for (const [name] of columns) {
    const cell = node("th", name);
    cell.scope = "col";
    head.append(cell);
  }
  const body = element.createTBody();
  for (const item of items) {
    const row = body.insertRow();
    for (const [, read] of columns) {
      const value = typeof read === "function" ? read(item) : item[read];
      const cell = row.insertCell();
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? "—";
    }
  }
  scroll.append(element);
  return scroll;
}

function endpoint(ip, port) {
  if (!ip) return "—";
  return (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
}

function graph(type, label, labels, datasets, extra = {}) {
  if (!labels.length) return node("p", "Waiting for observations.", "hint");
  if (!window.Chart) return node("p", "Chart assets unavailable.", "error");
  const wrap = node("div", undefined, "chart");
  const canvas = node("canvas");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", label);
  wrap.append(canvas);
  charts.push(new window.Chart(canvas, {
    type, data: { labels, datasets },
    options: { maintainAspectRatio: false, animation: false, color: "#c8d6ed", ...extra },
  }));
  return wrap;
}

function alertTable(items) {
  return table([
    ["Last seen", item => stamp(item.last_seen)], ["Severity", item => severity(item.severity)],
    ["What triggered it", item => alertNames[item.rule] ?? item.rule], ["Status", item => alertStatus(item.status)], ["Program", "process"],
    ["Action", item => button("Details", () => alertDetail(item.id))],
  ], items, "No alerts to show. If you applied filters, try clearing them.");
}

function displayStatus(data) {
  monitorStatus.className = "badge " + data.status;
  monitorStatus.textContent = ({
    running: "Monitoring now", starting: "Starting monitor", degraded: "Monitoring interrupted",
    stale: "Monitor hasn’t checked in", stopped: "Monitoring stopped",
    interrupted: "Monitoring interrupted", "not started": "Monitoring hasn’t started",
  })[data.status] ?? data.status;
  monitorStatus.title = data.heartbeat ? "Monitor last checked in " + stamp(data.heartbeat) : "Waiting for monitor";
}

async function overview(version) {
  const data = await request("/overview");
  if (version !== revision || content.dataset.detail) return;
  for (const chart of charts) chart.destroy();
  charts = [];
  displayStatus(data);
  const c = data.counters;
  const cards = node("div", undefined, "cards");
  for (const [label, value] of [
    ["Network connections", c.connections], ["Programs using the network", c.processes],
    ["Security alerts", data.alerts], ["Critical alerts", data.critical],
    ["High-risk connections", c.high_risk],
  ]) {
    const card = node("div", undefined, "panel metric");
    card.append(node("span", label), node("strong", value ?? "—"));
    cards.append(card);
  }
  const protocol = Object.entries(c.protocols || {});
  const columns = node("div", undefined, "columns");
  columns.append(
    panel("Network activity", graph("line", "Sockets and newly observed sockets per poll",
      data.activity.map(item => new Date(item.timestamp * 1000).toLocaleTimeString()), [
        { label: "Sockets", data: data.activity.map(item => item.connections), borderColor: "#60e8c6", pointRadius: 1 },
        { label: "New sockets", data: data.activity.map(item => item.new_sockets), borderColor: "#91c7fa", pointRadius: 1 },
      ], { scales: { y: { beginAtZero: true, ticks: { color: "#a7b8d1" } }, x: { ticks: { color: "#a7b8d1", maxTicksLimit: 6 } } } })),
    panel("Connections by protocol", graph("doughnut", "TCP and UDP socket distribution",
      protocol.map(pair => pair[0]), [{ data: protocol.map(pair => pair[1]), backgroundColor: ["#60e8c6", "#72a7fb"] }])),
  );
  const lower = node("div", undefined, "columns");
  lower.append(panel("Recent alerts", alertTable(data.recent)),
    panel("Most contacted IP addresses", table([["Address", row => row[0]], ["Connections", row => row[1]]],
      c.peers || [], "No remote peers observed.")));
  const start = panel("Where to start",
    node("p", data.sampled ? "Check which programs are connecting, or review alerts for activity worth a closer look."
      : hosted ? "Connect a Windows computer to see its live network activity here."
        : "The dashboard will show network activity after the monitor completes its first check."),
    node("div", undefined, "links"));
  start.classList.add("start-panel");
  if (hosted && !data.sampled) start.lastElementChild.append(routeLink("profile", "Connect this computer"));
  else start.lastElementChild.append(routeLink("connections", "See live connections"), routeLink("alerts", "Review alerts"));
  content.replaceChildren(start, cards, columns, lower, node("p",
    data.sampled ? "Network activity last checked " + stamp(data.sampled) : "Waiting for the first network check.", "hint"));
  if (c.truncated) content.append(node("p", "The collector reached its sample limit. Some connections are missing from these totals.", "hint"));
}

async function listView(kind, version) {
  const form = node("form", undefined, "filters");
  const [search, query] = control("input", "q", "", kind === "alerts" ? "Search alerts"
    : kind === "connections" ? "Search by IP or program" : "Search by program or path");
  query.maxLength = 128;
  form.append(search);
  const initialPid = kind === "connections" ? pidContext : null;
  pidContext = null;
  if (kind === "alerts") {
    form.append(selectInput("severity", "Severity", [["", "Any"], ...["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(v => [v, v])])[0],
      selectInput("status", "Status", [["", "Any"], ...["open", "investigated", "resolved"].map(v => [v, alertStatus(v)])])[0]);
  } else {
    const [pid, input] = control("input", "pid", initialPid || "", "Process ID (PID)");
    input.inputMode = "numeric";
    input.pattern = "[0-9]{1,10}";
    const [history, check] = control("input", "history", "1", "Include history");
    check.type = "checkbox";
    check.checked = initialPid !== null;
    form.append(pid, history);
  }
  const apply = node("button", "Apply filters", "primary");
  form.append(apply);
  const result = node("div");
  let filters = new URLSearchParams();
  function render(items) {
    if (kind === "alerts") return alertTable(items);
    if (kind === "connections") return table([
      ["Last seen", item => stamp(item.timestamp)], [hosted ? "Monitored computer" : "This computer", item => endpoint(item.local_ip, item.local_port)],
      ["Other address", item => endpoint(item.remote_ip, item.remote_port)], ["Protocol", "protocol"], ["State", "state"],
      ["Direction", "direction"], ["PID", "pid"], ["Process", "process"], ["First seen", item => stamp(item.first_seen)],
      ["Risk", item => item.high_risk ? "High risk" : "—"],
    ], items, "No connections match. Clear your filters, or wait for the next network check.");
    return table([
      ["Observed", item => stamp(item.timestamp)], ["PID", "pid"], ["Process", "name"], ["Executable", "executable"],
      ["Status", "status"], ["Connections", "connections"],
      ["History", item => button("View connections", () => { pidContext = item.pid; location.hash = "connections"; })],
    ], items);
  }
  async function load() {
    const selected = filters;
    const data = await request("/" + kind + "?" + selected);
    if (version === revision && filters === selected && !content.dataset.detail) {
      result.replaceChildren(render(data.items), node("p", "Up to 250 newest matches.", "hint"));
    }
  }
  function applyFilters() {
    filters = new URLSearchParams([...new FormData(form)].filter(([, value]) => value !== ""));
    filters.set("limit", "250");
    return load();
  }
  form.addEventListener("submit", event => {
    event.preventDefault();
    attempt(apply, applyFilters);
  });
  content.replaceChildren(panel(null, form, result));
  if (kind !== "alerts") refreshList = load;
  await applyFilters();
}

async function alertDetail(id) {
  const version = revision;
  const detail = await request("/alerts/" + id);
  if (version !== revision) return;
  const [status, select] = selectInput("status", "Status", ["open", "investigated", "resolved"].map(v => [v, alertStatus(v)]));
  select.value = detail.status;
  const [note, text] = control("textarea", "note", "", "Investigation note");
  text.maxLength = 2000;
  const form = node("form", undefined, "filters");
  const save = node("button", "Save changes", "primary");
  form.append(status, note, save);
  form.addEventListener("submit", event => {
    event.preventDefault();
    attempt(save, async () => {
      await request("/alerts/" + id, "PATCH", { status: select.value, note: text.value });
      if (version === revision) await alertDetail(id);
    });
  });
  const record = Object.entries(detail).filter(([key, value]) => key !== "history" && value != null)
    .map(([key, value]) => [key.replaceAll("_", " "), ["timestamp", "last_seen", "first_seen"].includes(key)
      ? stamp(value) : key === "status" ? alertStatus(value) : value]);
  content.replaceChildren(panel(alertNames[detail.rule] ?? "Alert #" + id,
    button("Back to " + screens[route][0].toLowerCase(), () => navigate()),
    node("p", detail.reason), node("p", detail.action, "hint"),
    table([["Detail", r => r[0]], ["Value", r => r[1]]],
      record.filter(([key]) => !["reason", "action"].includes(key))),
    form, node("h2", "Investigation history"),
    table([["Time", row => stamp(row.timestamp)], ["Analyst", "actor"], ["Status", row => alertStatus(row.status)], ["Note", "note"]],
      detail.history, "No investigation updates.")));
  content.dataset.detail = "true";
}

function lookupForm(title, key, label, path, render) {
  const version = revision;
  const form = node("form", undefined, "filters");
  const [caption, input] = control("input", key, "", label);
  input.required = true;
  input.maxLength = 253;
  const submit = node("button", title, "primary");
  const result = node("div");
  form.append(caption, submit);
  form.addEventListener("submit", event => {
    event.preventDefault();
    attempt(submit, async () => {
      const response = await request(path, "POST", { [key]: input.value.trim() });
      if (version === revision) {
        result.replaceChildren(table([["Field", row => row[0]], ["Value", row => row[1]]],
          Object.entries(response).map(([field, value]) => [field.replaceAll("_", " "),
            ["timestamp", "checked", "retry_at"].includes(field) ? stamp(value) : Array.isArray(value) ? value.join(", ") : value])));
        if (render) await render();
      }
    });
  });
  return panel(null, form, result);
}

async function dnsView(version) {
  const result = node("div");
  const sourceStatus = node("p", "", "hint");
  async function load() {
    const data = await request("/dns");
    sourceStatus.textContent = "Windows DNS collection: " + (data.windows_status || "waiting for monitor");
    if (version === revision) result.replaceChildren(table([
      ["Time", row => stamp(row.timestamp)], ["Source", "source"], ["Name or resolver IP", "subject"],
      ["PID", "pid"], ["Result", "result"], ["Addresses", row => row.addresses?.join(", ") || row.answers],
    ], data.items, "No DNS events recorded."));
  }
  content.replaceChildren(lookupForm("Resolve", "domain", "Domain name", "/dns/resolve", load),
    panel("Recent domain activity", node("p", "A domain name appears when a lookup was recorded. An IP address by itself may belong to a DNS server.", "hint"), sourceStatus, result));
  await load();
}

async function anomalyView(version) {
  const data = await request("/anomaly");
  if (version !== revision) return;
  content.replaceChildren(panel("Recent network checks",
    node("p", "The monitor learns what is typical from at least 40 earlier checks. Unusual activity can come from normal changes, such as a backup or software update.", "hint"),
    table([["Checked at", row => stamp(row.timestamp)], ["Status", "status"], ["Earlier checks", "samples"],
      ["Decision score", "decision_score"], ["Largest differences from median", row => row.largest_deviations
        ?.map(d => d.feature + " " + d.observed + " vs " + d.baseline_median).join(" · ")]], data.items)));
}

function reports() {
  content.append(node("p", "Choose CSV for a spreadsheet, HTML for a browser, or JSON for another tool.", "hint"));
  for (const period of ["daily", "weekly"]) {
    for (const kind of ["alerts", "connections"]) {
      const links = node("div", undefined, "links");
      for (const format of ["json", "csv", "html"]) {
        const link = node("a", "Download " + format.toUpperCase());
        link.href = "/api/reports/" + period + "." + format + "?kind=" + kind;
        links.append(link);
      }
      const window = period === "daily" ? "last 24 hours" : "last 7 days";
      content.append(panel((kind === "alerts" ? "Security alerts" : "Connection history") + " · " + window, links));
    }
  }
}

const settingsLabels = {
  interval: "Polling interval (seconds)", suspicious_ports: "Watched remote ports",
  expected_listeners: "Expected TCP listen ports", expected_remote_ports: "Expected outbound ports",
  ip_allowlist: "IP allowlist (IP or CIDR)", ip_blocklist: "IP blocklist (IP or CIDR)",
  domain_allowlist: "Domain allowlist", frequency: "Concurrent socket threshold",
  attempts: "Repeated SYN observation threshold", thresholds: "Medium, high and critical score cutoffs",
  minimum_severity: "Minimum stored alert severity", retention_days: "Telemetry retention (days)",
  ml_enabled: "Enable anomaly model", windows_dns: "Read Windows DNS Client events", auto_reputation: "Automatically check sampled public IPs",
};

async function settingsView(version) {
  const response = await request("/settings");
  if (version !== revision) return;
  const form = node("form");
  const grid = node("div", undefined, "form-grid");
  const inputs = new Map();
  for (const [key, label] of Object.entries(settingsLabels)) {
    if (hosted && ["interval", "auto_reputation", "windows_dns"].includes(key)) continue;
    const value = response.settings[key];
    const [wrapper, input] = key === "minimum_severity" ?
      selectInput(key, label, ["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(v => [v, v])) :
      control("input", key, "", label);
    if (typeof value === "boolean") { input.type = "checkbox"; input.checked = value; }
    else if (Array.isArray(value)) input.value = value.join(", ");
    else {
      if (typeof value === "number") input.type = "number";
      input.value = value;
    }
    inputs.set(key, [input, value]);
    grid.append(wrapper);
  }
  const save = node("button", "Save settings", "primary");
  form.append(grid, save);
  form.addEventListener("submit", event => {
    event.preventDefault();
    attempt(save, async () => {
      const updates = {};
      for (const [key, [input, original]] of inputs) {
        if (typeof original === "boolean") updates[key] = input.checked;
        else if (typeof original === "number") updates[key] = input.value === "" ? null : Number(input.value);
        else if (Array.isArray(original)) {
          const values = input.value.split(",").map(value => value.trim()).filter(Boolean);
          updates[key] = key.includes("ports") || ["expected_listeners", "thresholds"].includes(key)
            ? values.map(Number) : values;
        } else updates[key] = input.value;
      }
      await request("/settings", "PATCH", updates);
      if (version === revision) showFeedback("Settings saved.");
    });
  });
  content.replaceChildren(panel("Monitor configuration",
    node("p", hosted ? "Use commas between list entries. A connected collector sends about one sample per minute."
      : "Use commas between list entries. Automatic reputation checks send public peer IPs to AbuseIPDB.", "hint"), form),
    panel("Deployment configuration", node("p", "AbuseIPDB key " + (response.reputation_configured ? "configured" : "unconfigured") +
      ". Manage credentials and the SQLite path through environment variables.")));
}

async function profileView(version) {
  const profile = await request("/profile");
  if (version !== revision) return;
  content.replaceChildren(panel("Account details",
    table([["Field", row => row[0]], ["Value", row => row[1]]], [["Full name", profile.name], ["Email", profile.email]])));
  if (!profile.hosted) return;

  const result = node("div", undefined, "connection-result");
  result.setAttribute("aria-live", "polite");
  const connect = button("Connect this computer", async () => {
    const pairing = await request("/collector/pairing", "POST", {});
    if (version !== revision) return;
    const link = node("a", "Open Windows collector");
    const query = new URLSearchParams({ origin: pairing.origin, code: pairing.code });
    link.href = "guardianpro://connect?" + query;
    result.replaceChildren(node("p", "Approve the connection in the collector window. If it didn’t open, use the link below.", "hint"), link);
    window.location.assign(link.href);
  });
  connect.classList.add("primary");
  const disconnect = button("Disconnect computer", async () => {
    await request("/collector/token", "DELETE");
    if (version === revision) {
      await profileView(version);
      showFeedback("Computer disconnected.");
    }
  });
  disconnect.disabled = !profile.collector_connected;
  const installer = node("a", "Download Windows setup");
  installer.href = "/api/collector/windows";
  const actions = node("div", undefined, "links");
  actions.append(connect, installer);
  if (profile.collector_connected) actions.append(disconnect);
  content.append(panel("Connect this computer",
    node("p", "Install the collector once on Windows, then connect from this page whenever you want to monitor."),
    actions,
    node("p", "First time? Extract the download and open Install Collector.cmd. The setup uses Python for Windows.", "hint"),
    result));
}

async function navigate() {
  const version = ++revision;
  const hash = location.hash.slice(1);
  route = Object.hasOwn(screens, hash) ? hash : "overview";
  refreshList = null;
  delete content.dataset.detail;
  for (const chart of charts) chart.destroy();
  charts = [];
  showFeedback();
  document.querySelector("#heading").textContent = screens[route][0];
  document.querySelector("#subtitle").textContent = screens[route][1];
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === "#" + route) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  content.setAttribute("aria-busy", "true");
  content.replaceChildren(node("p", "Loading…", "hint"));
  if (route !== "overview") updateStatus().catch(() => {});
  try {
    if (route === "overview") await overview(version);
    else if (["alerts", "connections", "processes"].includes(route)) await listView(route, version);
    else if (route === "dns") await dnsView(version);
    else if (route === "anomaly") await anomalyView(version);
    else if (route === "settings") await settingsView(version);
    else if (route === "profile") await profileView(version);
    else {
      content.replaceChildren();
      if (route === "reports") reports();
      if (route === "reputation") content.append(lookupForm("Check reputation", "ip", "Public IP", "/reputation"));
      if (route === "about") content.append(
        panel("Find the program behind a connection", node("p", "Open Live connections and search for an IP address or program. The PID is the number your computer assigns to a running program."),
          routeLink("connections", "See live connections")),
        panel("Understand an alert", node("p", "Open an alert’s details to see what triggered it and what to check. Add a note while you investigate, and mark it resolved when you’re done."),
          routeLink("alerts", "Review alerts")),
        panel("What the monitor can see", node("p", hosted
          ? "The dashboard shows samples from your connected collector. Short connections can finish between samples, and some program details depend on the collector’s permissions."
          : "The monitor checks this computer at regular intervals. Short connections may finish between checks, and the operating system may hide some program details.")));
    }
  } catch (error) {
    if (version === revision) { content.replaceChildren(); showFeedback(error.message, true); }
  } finally {
    if (version === revision) content.setAttribute("aria-busy", "false");
  }
}

window.addEventListener("hashchange", navigate);
document.querySelector("#refresh").addEventListener("click", navigate);
async function updateStatus() {
  const version = revision;
  const data = await request("/status");
  if (version === revision) displayStatus(data);
}

window.setInterval(async () => {
  if (polling || document.hidden || content.getAttribute("aria-busy") === "true") return;
  const version = revision;
  const canUpdateContent = !content.dataset.detail && !content.contains(document.activeElement);
  polling = true;
  try {
    if (route === "overview" && canUpdateContent) await overview(version);
    else {
      await updateStatus();
      if (version === revision && canUpdateContent && refreshList) await refreshList();
    }
  } catch (error) {
    if (version === revision) showFeedback(error.message, true);
  } finally {
    polling = false;
  }
}, 10000);
navigate();
