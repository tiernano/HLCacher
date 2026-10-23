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

## Modes, per device

There is no single global switch. Each **device** gets a mode, picked in the
dashboard:

| Mode | Behaviour |
|---|---|
| `Off` | Everything tunnels, exactly as today. |
| `Allowlist` | Only hosts on the interception allowlist are decrypted. |
| `All` | Everything is decrypted except the passthrough list. |

Devices nobody has configured use the **default mode**, which is `Off` out of
the box. So turning on the CA changes nothing until you pick a mode for a
device or change the default.

Typical setup: build servers and VMs with the CA installed on `All` or
`Allowlist`, phones and the family laptop on `Off`. Pinning detection runs for
every device that isn't `Off`. It matters most on `All`, where it is what
keeps apps working.

The interception allowlist and the passthrough list are shared by all
devices. The mode decides which of them applies.

## Identifying devices

Per-device modes only work if HLCacher can tell devices apart. Behind
Docker's port publishing that often fails: with Docker Desktop or OrbStack on
a Mac, and with Docker's userland proxy on Linux, every connection arrives
from the bridge gateway's IP. HLCacher therefore supports four ways to
identify a device, checked in this order:

1. **Proxy username.** The client puts a name in the proxy URL:
   `http://buildbox@hlcacher:3128` (any password, or none). HLCacher reads
   `Proxy-Authorization: Basic` on the `CONNECT` and on plain HTTP requests
   and uses the username as the device name. This works through any NAT. apt
   (`Acquire::http::Proxy "http://buildbox@hlcacher:3128";`), curl, wget,
   Docker, pip, npm and the `http_proxy` environment variable all support it.
   Browsers and macOS/Windows system proxy settings handle it poorly (they
   prompt), so those are better served by option 2. HLCacher never *requires*
   a username: without one it falls through to the next method. (If proxy
   auth is added later as access control, the same header carries both.)
2. **Profile ports.** Extra proxy listeners, each tied to one mode, e.g.
   `3128` uses the default mode, `3129` is always `All`, `3130` is always
   `Off`. A device picks its mode by which port it uses. This works through
   any NAT and with every client, including browsers and system proxy
   settings. The PAC file takes a parameter (`/proxy.pac?mode=all`) and hands
   out the matching port, so a laptop's system settings can point at a PAC
   URL and get the right port.
3. **Source IP or network.** Matched against IP/CIDR rules ("10.0.5.0/24 is
   the lab VLAN"). This works only when HLCacher sees real client addresses:
   `network_mode: host` on Linux, a macvlan/ipvlan network that gives the
   container its own LAN IP, or a Linux host with
   `"userland-proxy": false` in `daemon.json`. On a Mac with OrbStack or
   Docker Desktop it will see one address; the dashboard detects that (all
   recent clients share the Docker gateway IP) and says so, pointing at
   options 1 and 2.
4. **Default mode** for anything not matched.

The dashboard's **Devices** list shows every identity seen recently (name,
IP or port), with last seen, request count, CA status (see "Devices that
don't trust the CA") and a mode dropdown. Picking a mode there saves a rule.
New devices show up automatically, with the default mode, so you configure
a device after it has made its first request.

The README gets a short section for the Mac/OrbStack case: use profile ports
(or the PAC parameter) for the Mac itself, and proxy usernames for VMs and
containers.

## Connection flow

All of this lives in `ConnectTunnel`, after the `CONNECT` is accepted.

1. Reply `200 Connection Established` (as today).
2. Read the client's first TLS record and parse the ClientHello: SNI, ALPN
   list, and whether it carries Encrypted Client Hello (extension `0xfe0d`).
   If the bytes aren't a TLS handshake, tunnel.
3. Decide the mode for this connection. The host is the `CONNECT` target; if
   the SNI is present and differs from it, tunnel (don't guess). Tunnel when
   any of these hold:
   - the device's mode (see "Identifying devices") doesn't cover this host,
   - the host matches the passthrough list,
   - the device is marked "CA not trusted" (see below),
   - the ClientHello offers ECH,
   - the ALPN list is present and has no `http/1.1` (gRPC clients offer
     only `h2` and need end-to-end HTTP/2 with trailers; non-HTTP protocols).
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

   **HTTP/2** (`Tls:Http2`, on by default): when the client offers `h2`,
   HLCacher offers `h2, http/1.1` in its own handshake. Kestrel only speaks
   HTTP/2 on endpoints where it terminates TLS itself and turns `Http1AndHttp2`
   into HTTP/1.1 on the plain proxy port, so the proxy port stays HTTP/1.1
   and a second, HTTP/2-only endpoint on a random loopback port exists just
   for its connection pipeline: HLCacher captures that pipeline's `next` and
   runs h2 connections through it, with `ITlsConnectionFeature` and
   `ITlsApplicationProtocolFeature` set so Kestrel picks HTTP/2. Anything that
   actually connects to the loopback port is dropped. Upstream requests stay
   HTTP/1.1 through `HttpClient`; only the client side changes.

Handshake outcomes from step 5 onwards feed pinning detection.

## The CA

- Generated on first start when `Tls:Mode` isn't `Off`: ECDSA P-256,
  10-year validity, subject `CN=HLCacher CA (<hostname>)`, stored in
  `/data/ca/ca.crt` and `/data/ca/ca.key` (mode `0600`). The key never leaves
  that folder and is never served by the API.
- `GET /ca.crt` (and `/ca.pem`, plus `/ca.mobileconfig` as an Apple
  configuration profile for iPhone/iPad) on the web port serves the public certificate,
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
successful request from the same device to the same host cancels it out.

### Learning rule

Per (device, host) HLCacher keeps a small in-memory window of recent
outcomes (default 10 minutes). A host is added to the passthrough list when,
within the window and with no successful intercepted request for that pair:

- 2 or more rejected or dropped handshakes, or
- 3 or more failures of any kind, silent closes included.

A client hanging up while HLCacher is still completing the handshake (the
connection closes under it) counts as a dropped handshake; HLCacher's own
15-second handshake timeout counts as neither.

The learned entry is host-wide, not per device: pinning is a property of the
app talking to that host, and the next device with the same app would hit the
same failure. The entry records which devices triggered it, the signal, the
counts and first/last seen.

When every device shares one identity (the Docker NAT case with no usernames
or profile ports), learning still works, just with less precision. The
untrusted-device check below can't tell one phone from the rest, which is
one more reason to use usernames or profile ports there.

### Devices that don't trust the CA

A device that never installed the CA (or an Android phone, where apps ignore
user CAs) fails on every host. Without care, it would teach HLCacher to pass
through the whole internet. So, per device:

- If a device has failures on 5 or more distinct hosts within the window and
  no successful intercepted request ever, it is marked **CA not trusted**.
- From then on all of its connections tunnel, and its failures are not used
  to learn hosts. Host entries it already caused in that window are rolled
  back: ones learned from it alone are deleted, it leaves the device lists of
  the others, and entries you had turned off that it turned back on go off
  again.
- The Devices list shows the mark with a "Retry" button that clears it
  (after you install the CA). The mark also lapses after
  `Tls:Detection:UntrustedRetryMinutes` (60): an untrusted device is never
  intercepted, so it can't show it trusts the CA now unless it is tried
  again. A device that still doesn't trust it fails on a few hosts and is
  marked again.
- A single successful intercepted request also clears it.
- The mark is automatic and sits on top of the device's mode; it doesn't
  change the mode you picked.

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

| Category (`Tls:SeedCategories` name) | Patterns (examples) |
|---|---|
| `Apple` | `*.apple.com`, `*.icloud.com`, `*.mzstatic.com`, `*.apple-cloudkit.com`, `*.push.apple.com` |
| `Google` | `android.clients.google.com`, `play.google.com`, `play.googleapis.com`, `android.googleapis.com`, `fcm.googleapis.com`, `mtalk.google.com`, `*.gvt1.com`. Not `*.googleapis.com`: `storage.googleapis.com` serves many package downloads worth caching. |
| `Microsoft` | `*.update.microsoft.com` (HTTPS metadata is pinned; the payloads on `*.windowsupdate.com` are plain HTTP and cached anyway), `login.microsoftonline.com`, `login.live.com`, `*.events.data.microsoft.com` |
| `Messaging` | `*.whatsapp.net`, `*.whatsapp.com`, `*.signal.org`, `*.telegram.org`, `*.facebook.com`, `*.instagram.com`, `*.fbcdn.net` |
| `Security` | `*.1password.com`, `*.bitwarden.com`, `*.tailscale.com`, `*.okta.com`, `*.duosecurity.com` |

Banking, health and government hosts have no reliable public list, so they
are left to the manual passthrough list.

Seeded entries can be disabled individually; they are never deleted, so a
later seed update can't resurrect one the user turned off.

### Expiry

Learned entries don't expire by default (`Tls:LearnedExpiryDays: 0`). An app
that pinned last month almost certainly still pins, and re-probing costs a
user-visible failure each time. Entries show "last seen" so stale ones are easy
to spot and remove. Removing an entry re-enables interception; if the host is
still pinned it will simply be learned again.

## Upstream TLS details

Every HTTPS connection, tunnelled or intercepted, records what HLCacher can
see of its TLS session. Then the dashboard can answer questions like "which
hosts still use TLS 1.2", "whose certificate expires this month" and "why
did this connection fail".

### What is visible

| Detail | Tunnel | Intercept |
|---|---|---|
| SNI, client's ALPN list, TLS versions and cipher suites the client offered, ECH present | yes (ClientHello is plaintext) | yes |
| Negotiated TLS version and cipher suite | yes (read from the plaintext ServerHello) | yes (from HLCacher's own upstream `SslStream`) |
| Negotiated ALPN | TLS 1.2 only (it's encrypted in TLS 1.3) | yes |
| Server certificate chain | TLS 1.2 only; in TLS 1.3 the certificate is encrypted. Filled in by the certificate probe below | yes, the full chain |
| Chain validation result | from the probe | yes, from the real handshake: OK, or the reason (`RemoteCertificateNameMismatch`, `UntrustedRoot`, expired, …) |
| Upstream asked for a client certificate | no | yes |
| Handshake time | no (only the TCP connect time) | yes |

For tunnels, HLCacher keeps a small parser on the first bytes in each
direction (ClientHello and ServerHello, then for TLS 1.2 the Certificate
message). It reads them as they are pumped and never changes or delays them.

**Certificate probe.** Most traffic is TLS 1.3, so a tunnel alone usually
can't see the certificate. When a tunnelled host has no certificate on
record from the last 24 hours, HLCacher makes one background TLS handshake
to it (same SNI, then closes) and records the chain and validation result.
It is rate limited, never on the client's path, and can be turned off with
`Tls:ProbeCertificates`. It runs even when `Tls:Enabled` is false, so this
logging works before any interception is set up.

### Storage

Certificates are stored once, keyed by fingerprint; connections point at
them.

```sql
CREATE TABLE IF NOT EXISTS tls_certificates (
    fingerprint  TEXT PRIMARY KEY,      -- SHA-256 of the leaf, hex
    subject      TEXT NOT NULL,
    issuer       TEXT NOT NULL,
    sans         TEXT NOT NULL,         -- JSON array
    not_before   INTEGER NOT NULL,
    not_after    INTEGER NOT NULL,
    key_type     TEXT NOT NULL,         -- e.g. "ECDSA P-256", "RSA 2048"
    sig_alg      TEXT NOT NULL,
    chain        TEXT NOT NULL,         -- JSON: subject, issuer, fingerprint, expiry per intermediate/root
    first_seen   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tls_hosts (   -- latest known state per host, for the certificates view
    host         TEXT PRIMARY KEY,
    fingerprint  TEXT,
    validation   TEXT,                  -- ok | name_mismatch | untrusted_root | expired | ...
    tls_version  TEXT,
    cipher       TEXT,
    source       TEXT NOT NULL,         -- intercept | tunnel | probe
    checked_at   INTEGER NOT NULL
);
```

Columns added to `requests` (one value per TLS connection; every request on
an intercepted connection carries its connection's values):
`tls_sni`, `tls_version`, `tls_cipher`, `tls_alpn`, `tls_cert` (fingerprint),
`tls_validation`, `tls_handshake_ms`. The ClientHello offer (versions, suites,
ALPN list) isn't stored per request, only summarised per device, since it's
large and rarely needed.

### In the dashboard

- **Request details:** clicking a row in the recent-requests table opens a
  panel with the TLS fields and the certificate (subject, issuer, SANs,
  validity, fingerprint, chain).
- **Certificates page:** one row per host from `tls_hosts`: issuer, expiry
  (highlighted under 14 days), validation result, TLS version, last checked.
  Filters for "expiring soon", "invalid" and "TLS 1.2 or older".
- **Tiles:** TLS versions and top issuers for the chosen time window.

## Storage

New table next to the PAC work's `bypass_entries`:

```sql
CREATE TABLE IF NOT EXISTS tls_passthrough (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT NOT NULL UNIQUE,   -- same syntax as BypassRule: host, *.domain, wildcard
    source      TEXT NOT NULL,          -- seed | manual | learned
    category    TEXT,                   -- seed category, null otherwise
    reason      TEXT,                   -- e.g. "unknown_ca alert x3", "upstream requires client certificate"
    devices     TEXT,                   -- JSON array of device ids that triggered learning
    hits        INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    expires_at  INTEGER                 -- null = never
);

CREATE TABLE IF NOT EXISTS devices (
    id          TEXT PRIMARY KEY,       -- "user:buildbox", "ip:10.0.5.12", "port:3129"
    name        TEXT,                   -- display name, editable
    tls_mode    TEXT,                   -- off | allowlist | all; null = default mode
    ca_state    TEXT NOT NULL DEFAULT 'unknown',  -- unknown | trusted | untrusted
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS device_rules (   -- IP/CIDR rules that name a group of devices
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    network     TEXT NOT NULL UNIQUE,   -- CIDR
    name        TEXT,
    tls_mode    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tls_intercept_hosts (   -- the Allowlist-mode list
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT NOT NULL UNIQUE,
    created_at  INTEGER NOT NULL
);
```

Profile ports are config, not rows: they are listeners, so changing them
needs a restart.

The `requests` table also gains a `device` column, so the existing
"top clients" view can show device names instead of one Docker gateway IP.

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
   pattern, source badge (Seeded / Manual / Learned), reason, devices, last
   seen, hits. Actions: disable, remove, "keep" (turn a learned entry into a
   manual one), and "also bypass in PAC".
3. **Interception**: default mode, the interception allowlist, CA download
   and install instructions, regenerate CA, and a "Recent handshake failures"
   table showing suspects below the learning threshold (useful when something
   breaks and you want to add it by hand).

Plus a separate **Devices** page: every device seen recently with a mode
dropdown (Default / Off / Allowlist / All), CA status with "Retry", rename,
and the IP/CIDR rules. It shows a warning banner when all recent traffic
comes from one Docker gateway address, with the username and profile-port
setup steps.

## Configuration

| Key | Default |
|---|---|
| `Tls:Enabled` | `false` (creates the CA and turns the feature on) |
| `Tls:DefaultMode` | `Off` (`Off`, `Allowlist`, `All`); editable in the UI |
| `Tls:ProfilePorts` | `{}` (e.g. `{ "3129": "All", "3130": "Off" }`) |
| `Tls:DeviceFromProxyUser` | `true` |
| `Tls:AutoPassthrough` | `true` |
| `Tls:Detection:WindowMinutes` | `10` |
| `Tls:Detection:RejectThreshold` | `2` |
| `Tls:Detection:SilentCloseThreshold` | `3` |
| `Tls:Detection:SilentCloseSeconds` | `3` |
| `Tls:Detection:UntrustedDeviceHosts` | `5` |
| `Tls:Detection:UntrustedRetryMinutes` | `60` (`0` = only the Retry button) |
| `Tls:SeedCategories` | all categories |
| `Tls:LearnedExpiryDays` | `0` (never) |
| `Tls:ConstrainCa` | `false` |
| `Tls:LeafCacheSize` | `1000` |
| `Tls:ProbeCertificates` | `true` (background certificate probe for tunnelled hosts) |
| `Tls:Http2` | `true` (HTTP/2 to clients that offer it on decrypted connections) |

## Security notes

- The CA key can impersonate any site to any client that trusts it. It stays
  in `/data/ca` with `0600`, is never exposed over HTTP, and the dashboard
  says so plainly next to the download button.
- Interception means HLCacher sees passwords and cookies for intercepted
  hosts. Requests with `Authorization` or cookies are already never cached;
  the request log stores URL and metadata only, never bodies or headers, and
  that stays true for intercepted traffic.
- The dashboard has no login (decided for now), and device modes are
  picked in the UI (requested). So anyone on the LAN who can open the
  dashboard can change which devices get decrypted. Two things limit that:
  interception itself only turns on with `Tls:Enabled` in the config file,
  and decrypting only works for a device that already trusts the CA. Adding
  dashboard auth or a client-IP restriction on the web port is still worth
  doing before relying on this on a shared network. Proxy usernames identify
  devices; they are not authentication, since anyone can type any name.
- Upstream certificates are always validated (step 4). There is no "ignore
  upstream errors" switch; invalid upstreams are tunnelled so the client
  decides.

## Delivery

- **T0, TLS visibility** (works with interception off): ClientHello and
  ServerHello parsing on tunnels, the certificate probe, `tls_certificates` /
  `tls_hosts` tables and the new `requests` columns, request details panel,
  Certificates page.
- **T1, interception core**: CA generation and download, leaf minting, the
  ClientHello parser, upstream-first handshake with fallback to tunnel,
  device identification (username, profile ports, IP rules), per-device
  modes, the Devices & TLS page with the interception allowlist and a
  manual passthrough list, HTTP/1.1 only, hand-off to the existing pipeline,
  `device` column in the log. Clients that reject HLCacher's certificate are
  logged as `client_rejected`.
- **T2, pinning detection**: outcome classification, learning rule,
  untrusted-device detection, seed list, learned entries in
  `tls_passthrough`. Not included: the mutual-TLS auto-passthrough from step
  4 (such hosts tunnel already because the upstream check fails) and the
  per-entry hit counter.
- **T3, polish**: HTTP/2 to clients (done, see step 6), constrained CA,
  Prometheus counters for handshake outcomes.

Tests: unit tests for the ClientHello parser (SNI, ALPN, ECH, fragmented
records) and the learning rule with a fake clock; integration tests with a
local TLS upstream and three fake clients: one that trusts the CA, one whose
validation callback rejects (sends an alert), and one that completes the
handshake then closes. The second and third should be learned, the first
must never be.

## Open questions

1. ~~Default mode.~~ **Decided (2026-10-23):** per device, chosen in the
   UI; the default for unconfigured devices is `Off`.
2. **Granularity.** Built host-wide in T2, as proposed. Should they be per
   device instead, so a host pinned by one phone app is still intercepted for
   a server that fetches from it?
3. ~~Expiry.~~ Built as proposed: kept forever by default,
   `Tls:LearnedExpiryDays` expires them, and "Keep" turns a learned entry
   into a manual one that never expires.
4. **Constrained CA.** Worth making the default in `Allowlist` mode, given the
   reinstall cost when the allowlist changes?
