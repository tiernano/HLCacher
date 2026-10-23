"use strict";

let hours = 24;
let search = "";
const REFRESH_MS = 10000;

const $ = (id) => document.getElementById(id);

function fmtBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return `${(n / 1024 ** i).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

const fmtNum = (n) => Number(n).toLocaleString();
const pct = (hits, total) => (total ? `${Math.round((hits / total) * 100)}%` : "–");

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function get(path) {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

function fillTable(id, rows) {
  $(id).querySelector("tbody").innerHTML = rows.length
    ? rows.join("")
    : `<tr><td colspan="9" style="color:var(--text-muted)">No data yet</td></tr>`;
}

function renderSummary(s) {
  $("t-requests").textContent = fmtNum(s.requests);
  $("t-ratio").textContent = s.requests ? `${(s.hitRatio * 100).toFixed(1)}%` : "–";
  $("t-served").textContent = fmtBytes(s.bytesServed);
  $("t-saved").textContent = fmtBytes(s.bytesFromCache);
  $("t-cache").textContent = fmtBytes(s.cacheBytes);
  $("t-entries").textContent = `${fmtNum(s.cacheEntries)} objects · ${fmtBytes(s.cacheLimitBytes)} limit (${s.storage === "s3" ? "S3" : "disk"})`;
}

function renderChart(buckets) {
  const el = $("chart");
  const w = el.clientWidth || 800;
  const h = el.clientHeight || 220;
  const pad = { l: 40, r: 8, t: 8, b: 22 };
  const plotW = w - pad.l - pad.r;
  const plotH = h - pad.t - pad.b;

  if (!buckets.length) {
    el.innerHTML = `<svg viewBox="0 0 ${w} ${h}"><text class="empty" x="${w / 2}" y="${h / 2}" text-anchor="middle">No requests in this window</text></svg>`;
    return;
  }

  const max = Math.max(...buckets.map((b) => b.requests), 1);
  const step = plotW / buckets.length;
  const barW = Math.max(Math.min(step - 2, 24), 2);
  const y = (v) => pad.t + plotH - (v / max) * plotH;
  const daily = hours > 48;

  let svg = `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Requests per ${daily ? "day" : "hour"}">`;
  for (const t of [0, 0.5, 1]) {
    const v = Math.round(max * t);
    svg += `<line class="gridline" x1="${pad.l}" x2="${w - pad.r}" y1="${y(v)}" y2="${y(v)}"/>`;
    svg += `<text class="axis" x="${pad.l - 6}" y="${y(v) + 4}" text-anchor="end">${fmtNum(v)}</text>`;
  }

  const labelEvery = Math.ceil(buckets.length / 8);
  buckets.forEach((b, i) => {
    const x = pad.l + i * step + (step - barW) / 2;
    const misses = b.requests - b.hits;
    const hitTop = y(b.hits);
    const r = Math.min(4, barW / 2);
    if (b.hits > 0) {
      svg += `<rect class="hit" x="${x}" y="${hitTop}" width="${barW}" height="${pad.t + plotH - hitTop}" rx="${misses > 0 ? 0 : r}"/>`;
    }
    if (misses > 0) {
      // 2px surface gap between stacked segments.
      const top = y(b.requests);
      const bottom = b.hits > 0 ? hitTop - 2 : pad.t + plotH;
      svg += `<rect class="miss" x="${x}" y="${top}" width="${barW}" height="${Math.max(bottom - top, 1)}" rx="${r}"/>`;
    }
    svg += `<rect class="hover" data-i="${i}" x="${pad.l + i * step}" y="${pad.t}" width="${step}" height="${plotH}"/>`;
    if (i % labelEvery === 0) {
      const d = new Date(b.start);
      const label = daily ? d.toLocaleDateString([], { month: "short", day: "numeric" }) : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      svg += `<text class="axis" x="${pad.l + i * step + step / 2}" y="${h - 6}" text-anchor="middle">${label}</text>`;
    }
  });
  svg += "</svg>";
  el.innerHTML = svg;

  const tip = $("tooltip");
  el.querySelectorAll(".hover").forEach((rect) => {
    rect.addEventListener("mousemove", (e) => {
      const b = buckets[Number(rect.dataset.i)];
      const d = new Date(b.start);
      tip.innerHTML = `<div><strong>${daily ? d.toLocaleDateString() : d.toLocaleString([], { dateStyle: "short", timeStyle: "short" })}</strong></div>
        <div class="row"><span class="swatch hit"></span>From cache <strong>${fmtNum(b.hits)}</strong> · ${fmtBytes(b.bytesFromCache)}</div>
        <div class="row"><span class="swatch miss"></span>Upstream <strong>${fmtNum(b.requests - b.hits)}</strong> · ${fmtBytes(b.bytesFromUpstream)}</div>`;
      tip.hidden = false;
      tip.style.left = `${Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8)}px`;
      tip.style.top = `${e.clientY + 12}px`;
    });
    rect.addEventListener("mouseleave", () => (tip.hidden = true));
  });
}

function groupRows(rows, withSplit) {
  return rows.map((r) => {
    const bytes = withSplit
      ? `<td class="num">${fmtBytes(r.bytesFromCache)}</td><td class="num">${fmtBytes(r.bytesFromUpstream)}</td>`
      : `<td class="num">${fmtBytes(r.bytesFromCache + r.bytesFromUpstream)}</td>`;
    return `<tr><td class="wide" title="${esc(r.name)}">${esc(r.name)}</td><td class="num">${fmtNum(r.requests)}</td><td class="num">${pct(r.hits, r.requests)}</td>${bytes}</tr>`;
  });
}

const recentUrl = () => `/api/requests?limit=50${search ? `&search=${encodeURIComponent(search)}` : ""}`;

function renderRecent(recent) {
  fillTable("recent", recent.map((r) =>
    `<tr class="clickable" data-id="${r.id}"><td>${new Date(r.timestamp).toLocaleTimeString()}</td><td>${esc(r.source)}</td><td>${esc(r.clientIp)}</td>
     <td>${esc(r.method)}</td><td class="wide" title="${esc(r.url)}">${esc(r.url)}</td><td class="num">${r.status}</td>
     <td><span class="badge ${esc(r.cacheResult)}">${esc(r.cacheResult)}</span></td>
     <td>${r.tls ? esc(r.tls.version || "TLS") : ""}</td>
     <td class="num">${fmtBytes(r.bytesFromCache + r.bytesFromUpstream)}</td><td class="num">${fmtNum(r.durationMs)}</td></tr>`));
  if (search && !recent.length) {
    $("recent").querySelector("tbody").innerHTML =
      `<tr><td colspan="10" style="color:var(--text-muted)">No requests match “${esc(search)}”</td></tr>`;
  }
  $("recent-note").textContent = search
    ? `${recent.length === 50 ? "Latest 50" : fmtNum(recent.length)} matching · click a row for details`
    : "Click a row for details";
}

async function refreshRecent() {
  try {
    renderRecent(await get(recentUrl()));
  } catch (err) {
    console.error(err);
  }
}

async function refresh() {
  const q = `hours=${hours}`;
  try {
    const [summary, series, categories, hosts, clients, entries, recent, tls] = await Promise.all([
      get(`/api/stats/summary?${q}`),
      get(`/api/stats/timeseries?${q}`),
      get(`/api/stats/categories?${q}`),
      get(`/api/stats/hosts?${q}&limit=10`),
      get(`/api/stats/clients?${q}&limit=10`),
      get(`/api/cache/entries?order=size&limit=10`),
      get(recentUrl()),
      get(`/api/stats/tls?${q}`),
    ]);
    renderSummary(summary);
    renderChart(series);
    fillTable("categories", groupRows(categories, true));
    fillTable("hosts", groupRows(hosts, false));
    fillTable("clients", groupRows(clients, false));
    fillTable("entries", entries.map((e) =>
      `<tr><td class="wide" title="${esc(e.url)}">${esc(e.url)}</td><td class="num">${fmtBytes(e.size)}</td><td class="num">${fmtNum(e.hits)}</td></tr>`));
    renderRecent(recent);
    const tlsTotal = tls.versions.reduce((n, v) => n + v.requests, 0);
    fillTable("tls-versions", tls.versions.map((v) =>
      `<tr><td class="wide">${esc(v.name)}</td><td class="num">${fmtNum(v.requests)}</td><td class="num">${pct(v.requests, tlsTotal)}</td></tr>`));
    fillTable("tls-issuers", tls.issuers.map((i) =>
      `<tr><td class="wide" title="${esc(i.issuer)}">${esc(tlsShortName(i.issuer))}</td><td class="num">${fmtNum(i.hosts)}</td></tr>`));
  } catch (err) {
    console.error(err);
  }
}

document.querySelectorAll(".range button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".range button").forEach((b) => b.classList.toggle("active", b === btn));
    hours = Number(btn.dataset.hours);
    refresh();
  });
});

let searchTimer;
$("search").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    search = $("search").value.trim();
    refreshRecent();
  }, 250);
});
$("search-form").addEventListener("submit", (e) => {
  e.preventDefault();
  clearTimeout(searchTimer);
  search = $("search").value.trim();
  refreshRecent();
});

async function showDetails(id) {
  const { request: r, certificate, host } = await get(`/api/requests/${id}`);
  $("details-title").textContent = `${r.method} ${r.host}`;
  let html = `<dl class="kv">
    <dt>Time</dt><dd>${esc(new Date(r.timestamp).toLocaleString())}</dd>
    <dt>URL</dt><dd><code class="wrap">${esc(r.url)}</code></dd>
    <dt>Client</dt><dd>${esc(r.clientIp) || "–"}</dd>
    <dt>Result</dt><dd>${r.status} · <span class="badge ${esc(r.cacheResult)}">${esc(r.cacheResult)}</span> · ${fmtBytes(r.bytesFromCache + r.bytesFromUpstream)} in ${fmtNum(r.durationMs)} ms</dd>
  </dl>`;
  if (r.tls) {
    html += `<h3>TLS</h3>${tlsSessionHtml(r.tls)}`;
    if (certificate) {
      html += `<h3>Certificate</h3>${tlsCertificateHtml(certificate)}`;
    } else if (host) {
      html += `<h3>Latest certificate for this host</h3>
        <p class="help">From a ${esc(host.source)}${new Date(host.checkedAt).getTime() > 0 ? ` on ${esc(new Date(host.checkedAt).toLocaleString())}` : ""} · ${tlsValidationBadge(host.validation)}</p>
        ${tlsCertificateHtml(host.certificate)}`;
    }
  }
  $("details-body").innerHTML = html;
  if (!$("details").open) $("details").showModal();
}

$("recent").addEventListener("click", (e) => {
  const row = e.target.closest("tr[data-id]");
  if (row) showDetails(row.dataset.id).catch(console.error);
});
$("details-close").addEventListener("click", () => $("details").close());
$("details").addEventListener("click", (e) => { if (e.target === $("details")) $("details").close(); });

let resizeTimer;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(refresh, 250); // once the window stops changing, not per resize event
});
refresh();
setInterval(refresh, REFRESH_MS);
