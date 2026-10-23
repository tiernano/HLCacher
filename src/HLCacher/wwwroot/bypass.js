"use strict";

const $ = (id) => document.getElementById(id);

const KIND_LABELS = {
  PlainHostnames: "Plain hostnames",
  Host: "Host",
  Domain: "Domain",
  Wildcard: "Wildcard",
  Network: "Network",
};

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

async function load() {
  const data = await api("GET", "/api/bypass");
  $("pac-url").textContent = data.pacUrl;
  $("wpad-url").textContent = data.wpadUrl;
  $("proxy-address").textContent = data.proxyAddress;
  $("no-proxy").textContent = data.noProxy || "–";
  $("network-help").hidden = data.resolveHostnames;

  const rows = data.entries.map((e) => `<tr>
      <td><code>${esc(e.pattern)}</code></td>
      <td>${esc(KIND_LABELS[e.kind] || e.kind)}</td>
      <td class="wide" title="${esc(e.note)}">${esc(e.note)}</td>
      <td class="num"><button class="link danger" data-delete="${e.id}" aria-label="Remove ${esc(e.pattern)}">Remove</button></td>
    </tr>`);
  $("entries").querySelector("tbody").innerHTML = rows.length
    ? rows.join("")
    : `<tr><td colspan="4" class="muted">Nothing is bypassed: every request goes through HLCacher.</td></tr>`;
}

async function add(pattern, note) {
  await api("POST", "/api/bypass", { pattern, note });
}

$("add").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError();
  try {
    await add($("pattern").value, $("note").value);
    $("pattern").value = "";
    $("note").value = "";
    $("pattern").focus();
    await load();
  } catch (err) {
    showError(err.message);
  }
});

document.querySelectorAll("[data-preset]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    showError();
    const skipped = [];
    for (const [pattern, note] of JSON.parse(btn.dataset.preset)) {
      try {
        await add(pattern, note);
      } catch (err) {
        skipped.push(err.message);
      }
    }
    await load();
    if (skipped.length) showError(skipped.join(" "));
  });
});

$("entries").addEventListener("click", async (e) => {
  const id = e.target.dataset?.delete;
  if (!id) return;
  showError();
  try {
    await api("DELETE", `/api/bypass/${id}`);
    await load();
  } catch (err) {
    showError(err.message);
  }
});

$("restore").addEventListener("click", async () => {
  showError();
  try {
    await api("POST", "/api/bypass/restore-defaults");
    await load();
  } catch (err) {
    showError(err.message);
  }
});

document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($(btn.dataset.copy).textContent);
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = "Copy"), 1500);
    } catch {
      btn.textContent = "Copy failed";
    }
  });
});

load().catch((err) => showError(err.message));
