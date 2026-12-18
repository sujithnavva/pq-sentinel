"use strict";
let allAssets = [];
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g,
  c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(path + " -> HTTP " + r.status);
  return r.json();
}

function renderSummary(s) {
  const by = s.by_status || {};
  $("score").textContent = s.total ? s.readiness_score + "%" : "–";
  $("score-sub").textContent = s.total ? "PQC/hybrid/safe share" : "no assets yet";
  $("c-total").textContent = s.total;
  $("c-demo").textContent = s.demo_count ? s.demo_count + " demo assets" : "";
  $("c-vulnerable").textContent = by.vulnerable || 0;
  $("c-hybrid").textContent = by.hybrid || 0;
  $("c-safe").textContent = (by.pqc || 0) + (by["safe-symmetric"] || 0);
  $("c-unknown").textContent = by.unknown || 0;
  const banner = $("banner");
  if (s.demo_count) {
    banner.textContent = "Demo data loaded (" + s.demo_count +
      " sample assets, marked DEMO). Clear it before trusting results.";
    banner.classList.remove("hidden");
  } else banner.classList.add("hidden");
  const risks = (s.top_priorities || []).filter(r => r.hndl_priority > 0);
  $("top-risks").innerHTML = risks.length ? risks.map(r =>
    `<li><b>${esc(r.name)}</b> — ${esc(r.algorithm)}
     <span class="badge b-${esc(r.status)}">${esc(r.status)}</span>
     <span class="band-${esc(r.band)}">HNDL ${r.hndl_priority} (${esc(r.band)})</span></li>`
  ).join("") : '<li class="empty">No outstanding quantum risk. Load demo data or run a scan.</li>';
}

function renderTable() {
  const q = $("search").value.toLowerCase();
  const st = $("filter-status").value, ty = $("filter-type").value;
  const rows = allAssets.filter(a =>
    (!st || a.quantum_status === st) && (!ty || a.asset_type === ty) &&
    (!q || [a.name, a.location, a.algorithm, a.owner].join(" ").toLowerCase().includes(q)));
  $("row-count").textContent = rows.length + " of " + allAssets.length + " assets";
  $("assets-body").innerHTML = rows.length ? rows.map(a => `<tr>
    <td>${esc(a.name)} ${a.demo ? '<span class="demo-tag">DEMO</span>' : ""}</td>
    <td>${esc(a.asset_type)}</td><td>${esc(a.location)}</td>
    <td>${esc(a.algorithm)}${a.key_size ? " " + a.key_size : ""}</td>
    <td>${esc(a.protocol)}</td><td>${esc(a.exposure)}</td>
    <td><span class="badge b-${esc(a.quantum_status)}">${esc(a.quantum_status)}</span></td>
    <td class="band-${esc(a.band)}">${a.hndl_priority}</td>
    <td>${esc(a.expiry || "—")}</td></tr>`).join("")
    : '<tr><td colspan="9" class="empty">No assets match.</td></tr>';
}

async function refresh() {
  const data = await api("/api/assets");
  allAssets = data.assets;
  renderSummary(data.summary);
  renderTable();
}

async function busy(btn, fn) {
  btn.disabled = true;
  try { await fn(); } catch (e) { alert("Failed: " + e.message); }
  btn.disabled = false;
}

$("btn-demo").onclick = e => busy(e.target, async () => { await api("/api/demo", {method: "POST"}); await refresh(); });
$("btn-clear-demo").onclick = e => busy(e.target, async () => { await api("/api/demo", {method: "DELETE"}); await refresh(); });
$("btn-reset").onclick = e => {
  if (!confirm("Delete ALL inventory assets?")) return;
  busy(e.target, async () => { await api("/api/reset", {method: "POST"}); await refresh(); });
};
$("btn-scan").onclick = e => busy(e.target, async () => {
  const targets = $("targets").value.split("\n").map(s => s.trim()).filter(Boolean);
  if (!targets.length) { alert("Enter at least one target."); return; }
  $("scan-status").textContent = "Scanning " + targets.length + " target(s)…";
  const res = await api("/api/scans", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({targets, internal: $("internal").checked})});
  $("scan-status").textContent = "Done.";
  $("scan-results").innerHTML = res.scans.map(s =>
    `<p><b>${esc(s.target)}</b>: ` + (s.errors && s.errors.length
      ? `<span class="err">${esc(s.errors.join("; "))}</span>`
      : `<span class="ok">${s.assets.length} crypto asset(s) found</span>`) + "</p>").join("");
  await refresh();
});
$("btn-net-scan").onclick = e => busy(e.target, async () => {
  const targets = $("net-targets").value.split("\n").map(s => s.trim()).filter(Boolean);
  if (!targets.length) { alert("Enter at least one IP, CIDR or hostname."); return; }
  $("net-status").textContent = "Scanning " + targets.join(", ") + " …";
  const res = await api("/api/scans/network", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({targets, ports: $("net-ports").value.trim() || null})});
  $("net-status").textContent = "Done: " + res.hosts.length + " host(s), " +
    res.open_ports.length + " open port(s), " + res.assets.length + " crypto asset(s).";
  $("net-results").innerHTML =
    (res.errors && res.errors.length
      ? `<p class="err">${esc(res.errors.join("; "))}</p>` : "") +
    (res.open_ports.length
      ? `<div class="table-wrap"><table><thead><tr><th>Host</th><th>Port</th><th>Service</th></tr></thead><tbody>` +
        res.open_ports.map(r => `<tr><td>${esc(r.host)}</td><td>${r.port}</td><td>${esc(r.service)}</td></tr>`).join("") +
        `</tbody></table></div>`
      : "<p>No open ports found.</p>");
  await refresh();
});

$("btn-t1").onclick = e => busy(e.target, async () => {
  const provider = $("t1-provider").value, arg = $("t1-arg").value.trim();
  const body = {provider};
  if (provider === "aws" && arg) body.region = arg;
  if (provider === "gcp" && arg) body.project = arg;
  if (provider === "azure" && arg) body.vault_urls = arg.split(",").map(x => x.trim()).filter(Boolean);
  if (provider === "repo") body.path = arg;
  if (provider === "github") body.github_repo = arg;
  $("t1-status").textContent = "Running " + provider + " collector…";
  const res = await api("/api/scans/tier1", {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  $("t1-status").textContent = "Done: " + res.asset_count + " asset(s).";
  $("t1-results").innerHTML = (res.errors && res.errors.length
    ? `<p class="err">${esc(res.errors.join("; "))}</p>` : "<p class=\"ok\">No errors.</p>");
  await refresh();
});
$("btn-t1-import").onclick = e => busy(e.target, async () => {
  const file = $("t1-import-file").files[0];
  if (!file) { alert("Choose an export file first."); return; }
  const content = await file.text();
  const res = await api("/api/imports/tier1", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({format: $("t1-import-format").value, content})});
  $("t1-status").textContent = "Imported " + res.asset_count + " asset(s) from " + file.name + ".";
  $("t1-results").innerHTML = (res.errors && res.errors.length
    ? `<p class="err">${esc(res.errors.join("; "))}</p>` : "");
  await refresh();
});
["search", "filter-status", "filter-type"].forEach(id => $(id).addEventListener("input", renderTable));
refresh().catch(e => { $("scan-status").textContent = "Could not load inventory: " + e.message; });
