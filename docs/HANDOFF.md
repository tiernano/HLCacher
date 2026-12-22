# Handoff: state of HLCacher (2026-12-22)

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
| #16, #17 | CLAUDE.md and this handoff; `docker-compose.yml.example`, Mac tests in Docker |
| #29, #30, #37, #39, #40, #47 | Cache correctness: never cache credentialed requests, clean upstream failures, serve stale on revalidation errors, honour `Vary`, fetch uncached instead of waiting on another download |
| #41 | Loopback check on the resolved address of every upstream connection |
| #38, #42–#46, #51 | TLS fixes: retry untrusted devices, partial ClientHello, probe failures, effective device modes, one leaf per host, roll-back of re-enabled entries |
| #48 | Debug logging of every request and each CONNECT decision |
| #49, #63 | apt packages shared across mirrors, preferred mirror, Proxmox archive; other registries by host prefix |
| #50, #64 | Move the cache between storage backends instead of emptying it |
| #52, #58, #60 | CI (S3 tests against Garage, image smoke test), Dependabot, amd64/arm64 images on ghcr.io, chiseled base image |
| #61 | `/metrics` (Prometheus) and `/healthz` checking the database and S3 |
| #62 | MIT license, README for a public repo |

## Next steps

1. **Name-constrained CA (T3).** `Tls:ConstrainCa`: in Allowlist mode, add an
   X.509 Name Constraints extension to the CA permitting only allowlisted
   domains. Designed in TLS-INTERCEPTION.md ("The CA"), not started. Changing
   the allowlist means regenerating the CA and reinstalling on clients, so
   the dashboard should say that clearly. Whether it should be the default
   in Allowlist mode is an open question (below).
2. **More Prometheus counters.** `/metrics` has requests, bytes and cache
   size; TLS handshake outcomes (intercepted, tunnelled, rejected) are not
   counted yet.
3. **Hardening (PLAN.md phase 2).** Integration tests against a fake
   upstream, client IP allow-list on the proxy port, cache purge UI,
   structured logs. Dashboard auth is deliberately deferred; browser writes
   to `/api` from another origin are refused (`Web/CrossSiteGuard.cs`), and
   the threat model is in [SECURITY.md](../SECURITY.md).
4. **Depth (PLAN.md phase 3).** Windows Update range-fill tuning, npm /
   PyPI / NuGet pull-through endpoints. (apt mirror aliasing is done:
   `Upstreams/AptMirrors.cs`, #21.)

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

