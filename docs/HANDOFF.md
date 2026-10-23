# Handoff: state of HLCacher (2026-10-23)

Where the work stands, for whoever picks it up next. Conventions and how to
build are in [CLAUDE.md](../CLAUDE.md).

## Done (all merged to `main`, no open PRs)

| PR | What |
|---|---|
| #1 | Plan + scaffold: both ports, forward proxy with caching, CONNECT tunnelling, Docker registry and GitHub pull-through, SQLite index and request log, LRU eviction, dashboard, Dockerfile, compose, CI |
| #2, #3 | Loopback targets refused with a 502 (plus the OrbStack / Docker Desktop proxy-loop docs); client disconnects no longer logged as errors |
| #4 | PAC file (`/proxy.pac`, `/wpad.dat`) and the bypass list page |
| #5, #6 | TLS interception design ([TLS-INTERCEPTION.md](TLS-INTERCEPTION.md)), per-device modes |
| #7 | **T0**: TLS handshake logging, certificate probe, Certificates page |
| #8 | `Cache-Control: no-cache` on dashboard files |
| #9 | Pluggable blob storage with an S3 backend (Garage/MinIO); cache limits on the Settings page |
| #10 | **T1**: per-device interception, HLCacher CA, Devices & TLS page |
| #11 | URL/host search on the request log |
| #12 | **T2**: pinning detection, learned passthrough entries, seed list, untrusted-device detection with Retry |
| #13 | PAC file handles HTTPS explicitly; apt over HTTPS documented |
| #14 | **T3 (part)**: HTTP/2 to clients on decrypted connections |
| #15 | CA as an Apple configuration profile (`/ca.mobileconfig`) for iPhone/iPad |

## Next steps

1. **Name-constrained CA (T3).** `Tls:ConstrainCa`: in Allowlist mode, add an
   X.509 Name Constraints extension to the CA permitting only allowlisted
   domains. Designed in TLS-INTERCEPTION.md ("The CA"), not started. Changing
   the allowlist means regenerating the CA and reinstalling on clients, so
   the dashboard should say that clearly. Whether it should be the default
   in Allowlist mode is an open question (below).
2. **Prometheus counters (T3).** Handshake outcomes, cache hit/miss, bytes.
   Plan phase 2 also mentions a `/metrics` endpoint.
3. **Hardening (PLAN.md phase 2).** Integration tests against a fake
   upstream, client IP allow-list on the proxy port, cache purge UI,
   structured logs. Dashboard auth is deliberately deferred.
4. **Depth (PLAN.md phase 3).** apt mirror aliasing (so
   `gb.archive.ubuntu.com` and `archive.ubuntu.com` share entries), Windows
   Update range-fill tuning, npm / PyPI / NuGet pull-through endpoints.

Known limits worth knowing before touching TLS: h2-only clients (gRPC) are
still tunnelled; Kestrel won't do h2 on a non-TLS endpoint, which is why
`Http2Pipeline` borrows the pipeline of a hidden loopback HTTP/2 endpoint.
The mutual-TLS auto-passthrough and per-entry hit counter from the T2 design
were not built.

## Open questions for Tiernan

Ask before building anything that depends on these.

1. **LAN-subnet restriction on the proxy port.** Should the proxy refuse
   clients outside configured subnets, to avoid an open proxy? Note that
   with Docker NAT (OrbStack) every client looks like one IP, so this only
   bites with host networking or macvlan.
2. **Learned passthrough granularity.** Built host-wide. Should it be per
   device, so a host pinned by one phone app is still intercepted for a
   server that fetches from it?
3. **Constrained CA as default** in Allowlist mode, given the reinstall cost.

