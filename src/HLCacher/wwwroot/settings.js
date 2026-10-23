"use strict";

const $ = (id) => document.getElementById(id);
const UNITS = { MB: 1, GB: 1024, TB: 1024 * 1024 };

let loaded = null;

function fmtBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return `${(n / 1024 ** i).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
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
  return res.json();
}

function showError(message) {
  $("error").textContent = message || "";
  $("error").hidden = !message;
}

// Shows a size in MB in the largest unit that keeps it a round number.
function setSize(inputId, unitId, mb) {
  const unit = mb % UNITS.TB === 0 ? "TB" : mb % UNITS.GB === 0 ? "GB" : "MB";
  $(inputId).value = mb / UNITS[unit];
  $(unitId).value = unit;
}

function getSize(inputId, unitId) {
  return Math.round(Number($(inputId).value) * UNITS[$(unitId).value]);
}

const backend = () => document.querySelector("input[name=backend]:checked")?.value || "local";

function collect() {
  return {
    maxCacheSizeMb: getSize("cache-size", "cache-unit"),
    maxObjectSizeMb: getSize("object-size", "object-unit"),
    backend: backend(),
    s3: {
      endpoint: $("s3-endpoint").value.trim(),
      bucket: $("s3-bucket").value.trim(),
      region: $("s3-region").value.trim(),
      accessKey: $("s3-access").value.trim(),
      secretKey: $("s3-secret").value,
      prefix: $("s3-prefix").value.trim(),
      partSizeMb: Number($("s3-part").value) || 16,
      forcePathStyle: $("s3-path-style").checked,
    },
  };
}

function storageChanged(next) {
  const cur = loaded.settings;
  if (next.backend !== cur.backend) return true;
  if (next.backend !== "s3") return false;
  const a = next.s3, b = cur.s3;
  return a.endpoint !== (b.endpoint || "") || a.bucket !== (b.bucket || "") || a.region !== (b.region || "")
    || a.accessKey !== (b.accessKey || "") || a.prefix !== (b.prefix || "") || a.partSizeMb !== b.partSizeMb
    || a.forcePathStyle !== b.forcePathStyle || a.secretKey !== "";
}

const moving = () => loaded && loaded.usage.entries > 0 && storageChanged(collect()) && $("migrate").checked;

function refresh() {
  $("s3-fields").hidden = backend() !== "s3";
  const next = collect();
  $("object-warn").hidden = !(next.maxObjectSizeMb > next.maxCacheSizeMb);
  $("storage-change").hidden = !(loaded && loaded.usage.entries > 0 && storageChanged(next));
  $("storage-warn").hidden = $("migrate").checked;
  if (loaded) $("migrate-size").textContent = `${loaded.usage.entries.toLocaleString()} files, ${fmtBytes(loaded.usage.bytes)}`;
}

function showMigration(m) {
  $("migration").hidden = !m;
  if (!m) return;
  const failed = m.failed ? `, ${m.failed.toLocaleString()} skipped` : "";
  $("migration").textContent = m.running
    ? `Moving the cache to ${m.target}: ${m.copied.toLocaleString()} of ${m.total.toLocaleString()} files (${fmtBytes(m.bytes)})${failed}…`
    : m.error
      ? `Moving the cache to ${m.target} failed, still using the old storage: ${m.error}`
      : `Moved ${m.copied.toLocaleString()} files (${fmtBytes(m.bytes)}) to ${m.target}${failed}.`;
}

// Only the progress line updates while a move runs, so edits in the form aren't overwritten.
async function pollMigration() {
  const data = await api("GET", "/api/settings");
  if (data.migration?.running) {
    showMigration(data.migration);
    setTimeout(() => pollMigration().catch((err) => showError(err.message)), 2000);
  } else {
    render(data);
  }
}

function render(data) {
  loaded = data;
  const s = data.settings;
  setSize("cache-size", "cache-unit", s.maxCacheSizeMb);
  setSize("object-size", "object-unit", s.maxObjectSizeMb);
  document.querySelector(`input[name=backend][value=${s.backend}]`).checked = true;

  $("s3-endpoint").value = s.s3.endpoint || "";
  $("s3-bucket").value = s.s3.bucket || "";
  $("s3-region").value = s.s3.region || "";
  $("s3-access").value = s.s3.accessKey || "";
  $("s3-secret").value = "";
  $("s3-secret").placeholder = data.secretKeySet ? "Saved. Leave blank to keep it" : "";
  $("s3-prefix").value = s.s3.prefix || "";
  $("s3-part").value = s.s3.partSizeMb || 16;
  $("s3-path-style").checked = s.s3.forcePathStyle;

  const limit = s.maxCacheSizeMb * 1024 * 1024;
  const used = data.usage.bytes;
  const pct = limit ? Math.min(100, (used / limit) * 100) : 0;
  $("meter-fill").style.width = `${pct}%`;
  let usage = `${fmtBytes(used)} of ${fmtBytes(limit)} used (${pct.toFixed(pct < 10 ? 1 : 0)}%), ${data.usage.entries.toLocaleString()} files, stored in ${data.storage.kind === "s3" ? "S3" : "local disk"}: ${data.storage.description}`;
  if (data.storage.availableBytes != null) usage += `. ${fmtBytes(data.storage.availableBytes)} free on this disk`;
  $("usage").textContent = usage;
  if (s.backend === "local") $("local-desc").textContent = data.storage.kind === "local" ? data.storage.description : "The cache folder in the data volume.";

  $("override-help").hidden = !data.isCustomized;
  $("reset").hidden = !data.isCustomized;
  $("test-result").textContent = "";
  showMigration(data.migration);
  refresh();
}

async function load() {
  const data = await api("GET", "/api/settings");
  render(data);
  if (data.migration?.running) setTimeout(() => pollMigration().catch((err) => showError(err.message)), 2000);
}

$("settings").addEventListener("input", refresh);
$("settings").addEventListener("change", refresh);

$("settings").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError();
  const next = collect();
  if (moving()) {
    if (!confirm(`Copy ${fmtBytes(loaded.usage.bytes)} of cached files to the new storage, then switch to it?`)) return;
    $("save").disabled = true;
    $("status").textContent = "Checking the storage…";
    try {
      render(await api("POST", "/api/settings/migrate", next));
      $("status").textContent = "";
      setTimeout(() => pollMigration().catch((err) => showError(err.message)), 2000);
    } catch (err) {
      $("status").textContent = "";
      showError(err.message);
    } finally {
      $("save").disabled = false;
    }
    return;
  }

  if (loaded.usage.entries > 0 && storageChanged(next)
      && !confirm(`Changing storage empties the cache (${fmtBytes(loaded.usage.bytes)}). Continue?`)) {
    return;
  }

  $("save").disabled = true;
  $("status").textContent = next.backend === "s3" && storageChanged(next) ? "Checking the bucket…" : "Saving…";
  try {
    render(await api("PUT", "/api/settings", next));
    $("status").textContent = "Saved";
    setTimeout(() => ($("status").textContent = ""), 2500);
  } catch (err) {
    $("status").textContent = "";
    showError(err.message);
  } finally {
    $("save").disabled = false;
  }
});

$("test").addEventListener("click", async () => {
  showError();
  $("test").disabled = true;
  $("test-result").textContent = "Testing…";
  try {
    await api("POST", "/api/settings/test-storage", collect());
    $("test-result").textContent = "Connected: wrote, read and deleted a test object.";
  } catch (err) {
    $("test-result").textContent = "";
    showError(err.message);
  } finally {
    $("test").disabled = false;
  }
});

$("reset").addEventListener("click", async () => {
  showError();
  try {
    render(await api("POST", "/api/settings/reset"));
    $("status").textContent = "Back to config file defaults";
  } catch (err) {
    showError(err.message);
  }
});

load().catch((err) => showError(err.message));
