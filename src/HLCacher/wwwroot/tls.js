"use strict";

// Shared by the dashboard's request details and the Certificates page. Loaded before the page script,
// so it declares nothing that those scripts also declare.

const TLS_VALIDATION_LABELS = {
  ok: "Valid",
  name_mismatch: "Name mismatch",
  expired: "Expired",
  untrusted_root: "Untrusted root",
  incomplete_chain: "Incomplete chain",
  revoked: "Revoked",
  no_certificate: "No certificate",
  handshake_failed: "Handshake failed",
  chain_error: "Chain error",
};

function tlsEsc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function tlsValidationBadge(v) {
  if (!v) return `<span class="muted">–</span>`;
  return `<span class="badge ${v === "ok" ? "tls-ok" : "tls-bad"}">${tlsEsc(TLS_VALIDATION_LABELS[v] || v)}</span>`;
}

function tlsDaysLeft(notAfter) {
  return Math.floor((new Date(notAfter) - Date.now()) / 86400000);
}

function tlsExpiry(notAfter) {
  const days = tlsDaysLeft(notAfter);
  const date = new Date(notAfter).toLocaleDateString();
  const left = days < 0 ? `expired ${-days}d ago` : `${days}d left`;
  return `<span class="${days < 14 ? "warn" : ""}">${tlsEsc(date)} <span class="muted">(${left})</span></span>`;
}

// "CN=foo, O=Bar, C=US" -> "Bar" or "foo": the part people recognise.
function tlsShortName(dn) {
  const parts = Object.fromEntries(String(dn ?? "").split(/,\s*(?=[A-Z]+=)/).map((p) => {
    const i = p.indexOf("=");
    return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
  }));
  return parts.O || parts.CN || dn || "";
}

function tlsSessionHtml(tls) {
  if (!tls) return `<p class="muted">Not a TLS connection.</p>`;
  return `<dl class="kv">
    <dt>Server name (SNI)</dt><dd>${tlsEsc(tls.serverName) || `<span class="muted">none sent</span>`}</dd>
    <dt>Version</dt><dd>${tlsEsc(tls.version) || "–"}</dd>
    <dt>Cipher suite</dt><dd><code>${tlsEsc(tls.cipherSuite) || "–"}</code></dd>
    <dt>ALPN</dt><dd>${tlsEsc(tls.alpn) || `<span class="muted">${tls.version === "TLS 1.3" ? "encrypted in TLS 1.3" : "–"}</span>`}</dd>
    <dt>Certificate</dt><dd>${tls.validation ? tlsValidationBadge(tls.validation)
      : `<span class="muted">${tls.version === "TLS 1.3" ? "encrypted in TLS 1.3; the host's latest certificate is below" : "not seen"}</span>`}</dd>
    ${tls.handshakeMs != null ? `<dt>Handshake</dt><dd>${tls.handshakeMs} ms</dd>` : ""}
  </dl>`;
}

function tlsCertificateHtml(cert) {
  if (!cert) return `<p class="muted">No certificate on record yet.</p>`;
  const chain = (cert.chain || []).map((c) =>
    `<li>${tlsEsc(c.subject)} <span class="muted">· expires ${tlsEsc(new Date(c.notAfter).toLocaleDateString())}</span></li>`).join("");
  return `<dl class="kv">
    <dt>Subject</dt><dd>${tlsEsc(cert.subject)}</dd>
    <dt>Issuer</dt><dd>${tlsEsc(cert.issuer)}</dd>
    <dt>Names</dt><dd class="wrap">${(cert.subjectAlternativeNames || []).map(tlsEsc).join(", ") || "–"}</dd>
    <dt>Valid from</dt><dd>${tlsEsc(new Date(cert.notBefore).toLocaleString())}</dd>
    <dt>Expires</dt><dd>${tlsExpiry(cert.notAfter)}</dd>
    <dt>Key</dt><dd>${tlsEsc(cert.keyType)} · ${tlsEsc(cert.signatureAlgorithm)}</dd>
    <dt>SHA-256</dt><dd><code class="wrap">${tlsEsc(cert.fingerprint)}</code></dd>
    <dt>Chain</dt><dd>${chain ? `<ol class="chain">${chain}</ol>` : `<span class="muted">not recorded</span>`}</dd>
  </dl>`;
}
