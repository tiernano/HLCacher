"use strict";

const $ = (id) => document.getElementById(id);
const MODES = ["Off", "Allowlist", "All"];

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function showError(message) {
  $("error").textContent = message || "";
  $("error").hidden = !message;
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try { message = (await res.json()).error || message; } catch { /* not JSON */ }
    throw new Error(message);
  }
  return res.status === 204 ? null : res.json();
}

function emptyRow(cols, text) {
  return `<tr><td colspan="${cols}" class="muted">${text}</td></tr>`;
}

function ago(when) {
  const s = Math.max(0, (Date.now() - new Date(when)) / 1000);
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return new Date(when).toLocaleDateString();
}

function modeSelect(device) {
  const followed = device.mode ? "" : ` (${device.effectiveMode})`;
  const options = [`<option value="">Default${esc(followed)}</option>`]
    .concat(MODES.map((m) => `<option ${device.mode === m ? "selected" : ""}>${m}</option>`));
  return `<select data-device="${esc(device.id)}" aria-label="Mode for ${esc(device.id)}">${options.join("")}</select>`;
}

async function loadTls() {
  const tls = await api("GET", "/api/tls");
  $("tls-on").hidden = !tls.enabled;
  $("tls-off").hidden = tls.enabled;
  $("default-mode").value = tls.defaultMode;
  document.querySelectorAll(".proxy-port").forEach((el) => (el.textContent = tls.proxyPort));
  $("profile-ports").innerHTML = tls.profilePorts.length
    ? tls.profilePorts.map((p) => `<code>:${p.port}</code> ${esc(p.mode)}`).join(" · ")
    : `<span class="muted">none (set <code>HLCacher__Tls__ProfilePorts__3129=All</code> to add one)</span>`;
  if (tls.ca) {
    $("ca-subject").textContent = tls.ca.subject;
    $("ca-expiry").textContent = new Date(tls.ca.notAfter).toLocaleDateString();
    $("ca-fp").textContent = tls.ca.fingerprint;
    document.querySelectorAll(".ca-url").forEach((el) => (el.textContent = tls.ca.url));
  }
}

async function loadDevices() {
  const data = await api("GET", "/api/devices");
  $("nat-warning").hidden = !data.natSuspected;
  $("devices").querySelector("tbody").innerHTML = data.devices.length
    ? data.devices.map((d) => `<tr>
        <td><code>${esc(d.id)}</code>${d.lastIp && !d.id.startsWith("ip:") ? `<div class="muted">${esc(d.lastIp)}</div>` : ""}</td>
        <td><input class="inline" data-name="${esc(d.id)}" value="${esc(d.name)}" placeholder="Add a name" aria-label="Name for ${esc(d.id)}"></td>
        <td>${modeSelect(d)}<div class="muted">${d.mode ? "" : `from ${esc(d.modeSource)}`}</div></td>
        <td title="${esc(new Date(d.lastSeen).toLocaleString())}">${ago(d.lastSeen)}</td>
        <td><button class="link danger" data-forget="${esc(d.id)}">Forget</button></td></tr>`).join("")
    : emptyRow(5, "No devices yet");
  $("rules").querySelector("tbody").innerHTML = data.rules.length
    ? data.rules.map((r) => `<tr><td><code>${esc(r.network)}</code></td><td>${esc(r.name)}</td><td>${esc(r.mode)}</td>
        <td><button class="link danger" data-delete="/api/devices/rules/${r.id}">Remove</button></td></tr>`).join("")
    : emptyRow(4, "No rules");
  return data;
}

async function loadList(name, tableId, withSource) {
  const entries = await api("GET", `/api/tls/${name}`);
  $(tableId).querySelector("tbody").innerHTML = entries.length
    ? entries.map((e) => `<tr><td><code>${esc(e.pattern)}</code></td><td>${esc(e.note)}</td>
        ${withSource ? `<td>${esc(e.source)}</td>` : ""}
        <td><button class="link danger" data-delete="/api/tls/${name}/${e.id}">Remove</button></td></tr>`).join("")
    : emptyRow(withSource ? 4 : 3, "Empty");
}

async function loadAll() {
  try {
    await Promise.all([loadTls(), loadDevices(), loadList("allowlist", "allowlist", false), loadList("passthrough", "passthrough", true)]);
  } catch (err) {
    showError(err.message);
  }
}

async function run(action) {
  showError("");
  try {
    await action();
  } catch (err) {
    showError(err.message);
  }
  await loadAll();
}

function deviceRow(id) {
  return {
    name: document.querySelector(`[data-name="${CSS.escape(id)}"]`)?.value ?? null,
    mode: document.querySelector(`[data-device="${CSS.escape(id)}"]`)?.value || null,
  };
}

document.addEventListener("change", (e) => {
  const id = e.target.dataset.device || e.target.dataset.name;
  if (id) run(() => api("PUT", `/api/devices/${encodeURIComponent(id)}`, deviceRow(id)));
  if (e.target.id === "default-mode") run(() => api("PUT", "/api/tls/default-mode", { mode: e.target.value }));
});

document.addEventListener("click", (e) => {
  const t = e.target;
  if (t.dataset.delete) run(() => api("DELETE", t.dataset.delete));
  if (t.dataset.forget) run(() => api("DELETE", `/api/devices/${encodeURIComponent(t.dataset.forget)}`));
  if (t.dataset.preset) {
    run(async () => {
      for (const [pattern, note] of JSON.parse(t.dataset.preset)) {
        await api("POST", `/api/tls/${t.dataset.list}`, { pattern, note }).catch(() => {});
      }
    });
  }
});

function onSubmit(formId, path, toBody) {
  $(formId).addEventListener("submit", (e) => {
    e.preventDefault();
    const form = new FormData(e.target);
    run(async () => {
      await api("POST", path, toBody(form));
      e.target.reset();
    });
  });
}

onSubmit("add-rule", "/api/devices/rules", (f) => ({ network: f.get("network"), name: f.get("name"), mode: f.get("mode") }));
onSubmit("add-allow", "/api/tls/allowlist", (f) => ({ pattern: f.get("pattern"), note: f.get("note") }));
onSubmit("add-pass", "/api/tls/passthrough", (f) => ({ pattern: f.get("pattern"), note: f.get("note") }));

loadAll();
setInterval(() => {
  // Don't redraw under someone who is typing a name.
  if (!document.activeElement?.matches("input.inline")) loadDevices().catch(() => {});
}, 15000);
