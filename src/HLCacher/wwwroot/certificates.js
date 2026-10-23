"use strict";

const $ = (id) => document.getElementById(id);
let filter = "";
let hosts = [];

async function load() {
  const res = await fetch(`/api/tls/hosts?filter=${encodeURIComponent(filter)}`);
  if (!res.ok) throw new Error(`${res.status}`);
  hosts = await res.json();
  $("count").textContent = `${hosts.length} host${hosts.length === 1 ? "" : "s"}`;
  $("hosts").querySelector("tbody").innerHTML = hosts.length
    ? hosts.map((h, i) => {
      const c = h.certificate;
      const checked = h.checkedAt && new Date(h.checkedAt).getTime() > 0 ? new Date(h.checkedAt).toLocaleString() : "–";
      return `<tr class="clickable" data-i="${i}">
        <td class="wide" title="${tlsEsc(h.host)}">${tlsEsc(h.host)}</td>
        <td title="${tlsEsc(c?.issuer)}">${c ? tlsEsc(tlsShortName(c.issuer)) : `<span class="muted">–</span>`}</td>
        <td>${c ? tlsExpiry(c.notAfter) : `<span class="muted">–</span>`}</td>
        <td>${tlsValidationBadge(h.validation)}</td>
        <td>${tlsEsc(h.version) || "–"}</td>
        <td><code>${tlsEsc(h.cipherSuite) || "–"}</code></td>
        <td>${tlsEsc(h.source)}</td>
        <td>${tlsEsc(checked)}</td></tr>`;
    }).join("")
    : `<tr><td colspan="8" class="muted">No hosts ${filter ? "match this filter" : "seen yet"}</td></tr>`;
}

$("hosts").addEventListener("click", (e) => {
  const row = e.target.closest("tr[data-i]");
  if (!row) return;
  const h = hosts[Number(row.dataset.i)];
  $("details-title").textContent = h.host;
  $("details-body").innerHTML = `<dl class="kv">
      <dt>Result</dt><dd>${tlsValidationBadge(h.validation)}</dd>
      <dt>TLS</dt><dd>${tlsEsc(h.version) || "–"} · <code>${tlsEsc(h.cipherSuite) || "–"}</code></dd>
    </dl>
    <h3>Certificate</h3>${tlsCertificateHtml(h.certificate)}`;
  $("details").showModal();
});

document.querySelectorAll("[data-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    filter = btn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
    load().catch(console.error);
  });
});

$("details-close").addEventListener("click", () => $("details").close());
$("details").addEventListener("click", (e) => { if (e.target === $("details")) $("details").close(); });

load().catch(console.error);
setInterval(() => load().catch(console.error), 30000);
