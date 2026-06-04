const el = (id) => document.getElementById(id);
const rows = el("rows");
let currentId = null;
let events = null;
let startedAt = 0;

function config() {
  const mode = el("source").value;
  const target = el("targets").value.trim();
  const cfg = {
    Port: number("port"),
    Threads: number("threads"),
    Timeout: number("timeout"),
    MaxTargets: number("maxTargets"),
    OutputPath: el("output").value.trim(),
    EnableIPv6: el("ipv6").checked,
    DNSServer: el("dns").value.trim(),
    ServerName: el("sni").value.trim(),
    ALPN: el("alpn").value.split(",").map((v) => v.trim()).filter(Boolean),
    CurveProfile: el("curve").value,
    Verbose: el("verbose").checked,
    RequireTLS13: el("tls13").checked,
    RequireH2: el("h2").checked
  };
  if (mode === "addr") cfg.Addr = target;
  if (mode === "list") cfg.InputText = target;
  if (mode === "url") cfg.URL = target;
  return cfg;
}

function number(id) {
  return Number.parseInt(el(id).value, 10) || 0;
}

async function start() {
  clearRows();
  setRunning(true);
  startedAt = Date.now();
  const res = await fetch("/api/scans", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(config())
  });
  if (!res.ok) {
    setRunning(false);
    setStatus(await res.text(), "Error");
    return;
  }
  currentId = (await res.json()).id;
  events = new EventSource(`/api/scans/${currentId}/events`);
  events.onmessage = (message) => handleEvent(JSON.parse(message.data));
  events.onerror = () => setStatus("Event stream disconnected.", "Error");
}

async function stop() {
  if (!currentId) return;
  await fetch(`/api/scans/${currentId}`, {method: "DELETE"});
  setStatus("Stopping...", "Stopping");
}

function handleEvent(event) {
  if (event.type === "status") setStatus(event.status, "Scanning");
  if (event.type === "result") {
    updateMetrics(event.scanned, event.found);
    addRow(event.result);
  }
  if (event.type === "done") {
    updateMetrics(event.scanned, event.found);
    setStatus(`Completed. Found ${event.found} feasible targets.`, "Done");
    setRunning(false);
  }
  if (event.type === "error") {
    setStatus(event.error, "Error");
    setRunning(false);
  }
}

function addRow(result) {
  const tr = document.createElement("tr");
  [
    statusOf(result),
    result.IP, result.Origin, result.TLS, result.ALPN, result.Curve,
    result.CertDomain, result.CertIssuer, result.GeoCode, detailsOf(result)
  ].forEach((value) => {
    const td = document.createElement("td");
    td.textContent = value || "";
    tr.appendChild(td);
  });
  rows.appendChild(tr);
}

function statusOf(result) {
  if (result.Feasible) return "Good";
  if (result.Error) return "Failed";
  return "Not match";
}

function detailsOf(result) {
  if (result.Feasible) return "Saved to CSV";
  if (result.Error) return result.Error;
  return "Connected, but did not match selected requirements";
}

function updateMetrics(scanned, found) {
  el("scanned").textContent = scanned || 0;
  el("found").textContent = found || 0;
  const seconds = Math.max(1, (Date.now() - startedAt) / 1000);
  el("rate").textContent = `${Math.round((scanned || 0) / seconds)}/s`;
}

function setStatus(text, state) {
  el("status").textContent = text;
  el("state").textContent = state;
}

function setRunning(running) {
  el("start").disabled = running;
  el("stop").disabled = !running;
  if (!running && events) {
    events.close();
    events = null;
  }
}

function clearRows() {
  rows.innerHTML = "";
  updateMetrics(0, 0);
}

el("start").addEventListener("click", start);
el("stop").addEventListener("click", stop);
el("clear").addEventListener("click", () => {
  clearRows();
  setStatus("Ready.", "Ready");
});

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
