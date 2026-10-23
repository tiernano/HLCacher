# TLS interception and pinning detection

Design for the opt-in TLS interception phase (phase 3 in
[PLAN.md](PLAN.md)), including automatic detection of certificate pinning so
pinned apps and sites fall back to a plain tunnel on their own.

Status: proposal. Nothing here is built yet.

## Why

Today every `CONNECT` is a blind TCP tunnel: it is logged by host and bytes but
never cached. A growing share of package traffic is HTTPS-only
(`download.docker.com`, `files.pythonhosted.org`, `objects.githubusercontent.com`,
many apt and npm mirrors), so it can't benefit from the cache. Interception
lets HLCacher decrypt chosen hosts with its own CA, run them through the same
`CachingFetcher`, and re-encrypt to the client.

The catch is that some clients refuse any certificate except the one they
expect (certificate pinning), and some never trust a user-installed CA at all
(most Android apps since Android 7). Intercepting those breaks them. Pinning
can't be seen in advance, but it can be detected after the fact, and the host
can then be sent down the plain tunnel from then on.

## Terms

- **Tunnel**: today's behaviour. Bytes are copied both ways, nothing is
  decrypted.
- **Intercept**: HLCacher terminates TLS with a leaf certificate signed by its
  CA, handles the HTTP requests inside (caching where policy allows), and
  makes its own TLS connection upstream.
- **Passthrough list**: hosts that are never intercepted, even when the
  interception mode would otherwise cover them. They are tunnelled. Entries
  come from a seed list, from the user, or are learned by pinning detection.
- **PAC bypass list** (built in the "PAC file and bypass list" work): hosts
  the client reaches *directly*, without touching HLCacher at all. This is a
  different list. A PAC-bypassed host never reaches the proxy, so it is never
  logged; a passthrough host still goes through the proxy and is logged as a
  tunnel.

## Modes

One setting, `Tls:Mode`:

| Mode | Behaviour |
|---|---|
| `Off` (default) | Everything tunnels, exactly as today. |
| `Allowlist` | Only hosts on `Tls:InterceptHosts` are intercepted. |
| `All` | Everything is intercepted except the passthrough list. |

Recommended for most homelabs: `Allowlist` with the package and download hosts
that matter. Pinning detection still runs in `Allowlist` mode (an allowlisted
host can still be pinned by some client), but it matters most in `All` mode,
where it is what keeps phones and apps working.

Interception can also be limited to client networks with
`Tls:InterceptClients` (CIDRs, empty means all). A sensible setup is to
intercept only for servers and VMs that have the CA installed and leave phones
and laptops on tunnel.

## Connection flow

All of this lives in `ConnectTunnel`, after the `CONNECT` is accepted.

1. Reply `200 Connection Established` (as today).
2. Read the client's first TLS record and parse the ClientHello: SNI, ALPN
   list, and whether it carries Encrypted Client Hello (extension `0xfe0d`).
   If the bytes aren't a TLS handshake, tunnel.
3. Decide the mode for this connection. The host is the `CONNECT` target; if
   the SNI is present and differs from it, tunnel (don't guess). Tunnel when
   any of these hold:
   - the mode doesn't cover this host or client,
   - the host matches the passthrough list,
   - the client is marked "CA not trusted" (see below),
   - the ClientHello offers ECH,
   - the ALPN list is present and has no `http/1.1` (gRPC-only clients,
     non-HTTP protocols; `h2` support comes later).
   To tunnel, open the upstream TCP connection and write the buffered
   ClientHello bytes first, then pump as today.
4. **Upstream first.** Before answering the client, connect upstream and do a
   real TLS handshake with the client's SNI and `http/1.1` ALPN, validating
   the server certificate against the system trust store. If that fails
   because the certificate is invalid, the server asks for a client
   certificate, or ALPN fails, fall back to a tunnel on a fresh upstream
   connection (replaying the ClientHello). That way HLCacher never hides a bad
   upstream certificate behind its own valid one: the client sees the real
   certificate and decides. Mutual-TLS hosts are added to the passthrough
   list automatically with reason `upstream requires client certificate`.
5. Mint (or reuse from cache) a leaf certificate for the host and complete
   the client handshake with `SslStream` as the server.
6. Hand the decrypted stream to Kestrel's HTTP pipeline by swapping
   `connection.Transport` for a pipe over the `SslStream` and calling `next`,
   the same way Kestrel's own `HttpsConnectionMiddleware` works. A connection
   feature (`IInterceptedTlsFeature`: host, port, upstream connection) tells
   `ForwardProxyMiddleware` that origin-form requests (`GET /path`) on this
   connection are for `https://host/`. Caching, policy and logging then work
   unchanged; cache keys use the `https://` URL so they never collide with
   plain HTTP entries.

Handshake outcomes from step 5 onwards feed pinning detection.

## The CA

- Generated on first start when `Tls:Mode` isn't `Off`: ECDSA P-256,
  10-year validity, subject `CN=HLCacher CA (<hostname>)`, stored in
  `/data/ca/ca.crt` and `/data/ca/ca.key` (mode `0600`). The key never leaves
  that folder and is never served by the API.
- `GET /ca.crt` (and `/ca.pem`) on the web port serves the public certificate,
  with install steps on the dashboard for Debian/Ubuntu
  (`/usr/local/share/ca-certificates` + `update-ca-certificates`), RHEL,
  Windows (`certutil -addstore Root`), macOS (Keychain, "Always Trust"),
  Docker (`/etc/docker/certs.d` is not enough; the daemon uses the system
  store) and Firefox (`security.enterprise_roots.enabled`).
- Leaf certificates: ECDSA P-256, SAN = the host, EKU `serverAuth`, validity
  30 days (well under Apple's 825-day and browsers' 398-day limits), backdated
  one hour for clock skew. Minted with `CertificateRequest`, kept in an
  in-memory LRU (default 1000 entries), re-minted on restart.
- Optional hardening, `Tls:ConstrainCa`: in `Allowlist` mode, put an X.509
  Name Constraints extension on the CA that permits only the allowlisted
  domains. A leaked key then can't be used against other sites. The cost is
  that changing the allowlist means regenerating the CA and reinstalling it
  on clients, so it's off by default.
- "Regenerate CA" in the dashboard replaces the key pair and clears the leaf
  cache. Every client has to reinstall it.

## Pinning detection

### What a pinned client looks like

From HLCacher's side (it is the TLS server towards the client), a client that
rejects our certificate shows up as one of:

| Signal | Typical cause |
|---|---|
| **Rejected handshake**: the client sends a fatal alert during the handshake: `bad_certificate` (42), `unsupported_certificate` (43), `certificate_unknown` (46), `unknown_ca` (48). | Browsers or apps that check the chain and don't trust the CA; pinning in Apple's frameworks and many native stacks. |
| **Dropped handshake**: the client closes or resets the TCP connection after our ServerHello/Certificate, without completing the handshake. | Clients that abort without an alert. |
| **Silent close**: the handshake completes, then the client closes within a few seconds without sending a single HTTP request. | Libraries that check pins *after* the handshake, e.g. OkHttp's `CertificatePinner`, many Android and iOS apps. |

With TLS 1.3 the client's alert is encrypted, so it can't be read off the wire
by HLCacher's own record parser. `SslStream` does decrypt it and fails
`AuthenticateAsServerAsync`; the alert code is in the exception chain (on
Linux, OpenSSL's `tlsv1 alert unknown ca` and friends). Classification reads
that, and falls back to "dropped handshake" when it can't tell. It doesn't
need to be exact, only to separate "client rejected us" from "we failed",
such as a cipher mismatch or our own bug, which are logged but never learned.

The silent-close signal is noisy on its own: browsers open speculative
preconnects and close them unused. So it carries less weight, and any
successful request from the same client to the same host cancels it out.

### Learning rule

Per (client IP, host) HLCacher keeps a small in-memory window of recent
outcomes (default 10 minutes). A host is added to the passthrough list when,
within the window and with no successful intercepted request for that pair:

- 2 or more rejected or dropped handshakes, or
- 3 or more silent closes.

The learned entry is host-wide, not per client: pinning is a property of the
app talking to that host, and the next client with the same app would hit the
same failure. The entry records which clients triggered it, the signal, the
counts and first/last seen.

### Clients that don't trust the CA at all

A client that never installed the CA (or an Android phone, where apps ignore
user CAs) fails on every host. Without care, it would teach HLCacher to pass
through the whole internet. So, per client IP:

- If a client has failures on 5 or more distinct hosts within the window and
  no successful intercepted request ever, it is marked **CA not trusted**.
- From then on all of its connections tunnel, and its failures are not used
  to learn hosts. Host entries it already caused in that window are rolled
  back.
- The dashboard lists these clients with a "Retry" button that clears the
  mark (after you install the CA). A single successful intercepted request
  also clears it.

### The first connection still fails

Detection is after the fact: the connection that revealed the pin has
already failed, and HLCacher can't redo a handshake once it has sent its
certificate. Most apps retry, and the retry is tunnelled once the threshold
is crossed, so in practice an app shows an error for one or two attempts the
first time it is seen. The seed list exists to avoid that for the well-known
cases.

### Seed list

Shipped as a data file (`Tls/passthrough-seeds.json`) grouped by category so
each group can be switched off in settings (`Tls:SeedCategories`). Starting
point, to be checked against real traffic before release:

| Category | Patterns (examples) |
|---|---|
| Apple | `*.apple.com`, `*.icloud.com`, `*.mzstatic.com`, `*.push.apple.com`, `*.itunes.apple.com` |
| Google / Android | `*.googleapis.com` (Play, FCM), `android.clients.google.com`, `play.google.com`, `*.gvt1.com` |
| Microsoft | `*.update.microsoft.com` (HTTPS metadata is pinned; the payloads on `*.windowsupdate.com` are plain HTTP and cached anyway), `login.microsoftonline.com`, `*.events.data.microsoft.com` |
| Messaging | `*.whatsapp.net`, `*.whatsapp.com`, `*.signal.org`, `*.telegram.org`, `*.facebook.com`, `*.instagram.com`, `*.fbcdn.net` |
| Security / auth | `*.1password.com`, `*.bitwarden.com`, `*.tailscale.com`, `*.okta.com`, `*.duosecurity.com` |
| Privacy | banking, health and government hosts: no reliable public list, so this category starts empty and is meant for the user's own bank etc. |

Seeded entries can be disabled individually; they are never deleted, so a
later seed update can't resurrect one the user turned off.

### Expiry

Learned entries don't expire by default (`Tls:LearnedExpiryDays: 0`). An app
that pinned last month almost certainly still pins, and re-probing costs a
user-visible failure each time. Entries show "last seen" so stale ones are easy
to spot and remove. Removing an entry re-enables interception; if the host is
still pinned it will simply be learned again.

## Storage

New table next to the PAC work's `bypass_entries`:

```sql
CREATE TABLE IF NOT EXISTS tls_passthrough (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT NOT NULL UNIQUE,   -- same syntax as BypassRule: host, *.domain, wildcard
    source      TEXT NOT NULL,          -- seed | manual | learned
    category    TEXT,                   -- seed category, null otherwise
    reason      TEXT,                   -- e.g. "unknown_ca alert x3", "upstream requires client certificate"
    clients     TEXT,                   -- JSON array of client IPs that triggered learning
    hits        INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    expires_at  INTEGER                 -- null = never
);

CREATE TABLE IF NOT EXISTS tls_clients (
    client_ip   TEXT PRIMARY KEY,
    state       TEXT NOT NULL,          -- trusted | untrusted
    since       INTEGER NOT NULL,
    note        TEXT
);
```

Patterns reuse `BypassRule` parsing from the PAC work (minus CIDR rules,
which don't apply to SNI host names), so both lists accept the same syntax.
Matching is done against an in-memory snapshot refreshed on change, so the
per-connection lookup never hits SQLite.

The `requests` table gains a `tls` column: `tunnel`, `intercept`,
`passthrough` or `failed:<signal>`. Intercepted requests get source `tls` and
the usual cache results, so they show up in the existing hit-ratio and
bytes-saved figures.

## Dashboard

Extend the bypass page from the PAC work into a "Bypass & TLS" page with
three sections, so the two lists sit side by side with a one-line explanation
of the difference:

1. **PAC bypass** (from the PAC work): clients connect directly.
2. **TLS passthrough**: goes through HLCacher, never decrypted. Columns:
   pattern, source badge (Seeded / Manual / Learned), reason, clients, last
   seen, hits. Actions: disable, remove, "keep" (turn a learned entry into a
   manual one), and "also bypass in PAC".
3. **Interception**: mode, allowlist, client networks, CA download and
   install instructions, regenerate CA, the "CA not trusted" client list, and
   a "Recent handshake failures" table showing suspects below the learning
   threshold (useful when something breaks and you want to add it by hand).

## Configuration

| Key | Default |
|---|---|
| `Tls:Mode` | `Off` (`Off`, `Allowlist`, `All`) |
| `Tls:InterceptHosts` | `[]` (patterns, used in `Allowlist` mode) |
| `Tls:InterceptClients` | `[]` (CIDRs; empty = all clients) |
| `Tls:AutoPassthrough` | `true` |
| `Tls:Detection:WindowMinutes` | `10` |
| `Tls:Detection:RejectThreshold` | `2` |
| `Tls:Detection:SilentCloseThreshold` | `3` |
| `Tls:Detection:SilentCloseSeconds` | `3` |
| `Tls:Detection:UntrustedClientHosts` | `5` |
| `Tls:SeedCategories` | all categories |
| `Tls:LearnedExpiryDays` | `0` (never) |
| `Tls:ConstrainCa` | `false` |
| `Tls:LeafCacheSize` | `1000` |

## Security notes

- The CA key can impersonate any site to any client that trusts it. It stays
  in `/data/ca` with `0600`, is never exposed over HTTP, and the dashboard
  says so plainly next to the download button.
- Interception means HLCacher sees passwords and cookies for intercepted
  hosts. Requests with `Authorization` or cookies are already never cached;
  the request log stores URL and metadata only, never bodies or headers, and
  that stays true for intercepted traffic.
- The dashboard has no login (decided for now). Once interception exists,
  anyone on the LAN who can open the dashboard can switch on interception for
  any host. Phase T1 should ship with at least the client-IP restriction on
  the web port, or dashboard auth, before `Tls:Mode` can be changed from the
  UI. Until then it's config-file only.
- Upstream certificates are always validated (step 4). There is no "ignore
  upstream errors" switch; invalid upstreams are tunnelled so the client
  decides.

## Delivery

- **T1, interception core**: CA generation and download, leaf minting, the
  ClientHello parser, upstream-first handshake with fallback to tunnel,
  `Allowlist` mode, HTTP/1.1 only, hand-off to the existing pipeline, `tls`
  column in the log. Config-file only.
- **T2, pinning detection**: outcome classification, learning rule,
  untrusted-client detection, seed list, `tls_passthrough` / `tls_clients`
  tables, `All` mode, dashboard section.
- **T3, polish**: HTTP/2 to clients (ALPN `h2`, set Kestrel's
  `ITlsApplicationProtocolFeature` before `next`), constrained CA, Prometheus
  counters for handshake outcomes.

Tests: unit tests for the ClientHello parser (SNI, ALPN, ECH, fragmented
records) and the learning rule with a fake clock; integration tests with a
local TLS upstream and three fake clients: one that trusts the CA, one whose
validation callback rejects (sends an alert), and one that completes the
handshake then closes. The second and third should be learned, the first
must never be.

## Open questions

1. **Default mode.** `Allowlist` (only listed package hosts; pinning
   detection is a safety net) or `All` (decrypt everything except
   passthrough; pinning detection does the heavy lifting)?
2. **Granularity.** Learned entries are host-wide. Should they be per client
   instead, so a host pinned by one phone app is still intercepted for a
   server that fetches from it?
3. **Expiry.** Keep learned entries forever (current proposal) or expire and
   re-probe them, e.g. after 30 days?
4. **Constrained CA.** Worth making the default in `Allowlist` mode, given the
   reinstall cost when the allowlist changes?
