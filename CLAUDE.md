# CLAUDE.md

Notes for Claude Code working on HLCacher. Read this first, then
[docs/HANDOFF.md](docs/HANDOFF.md) for the current state and what's next.

## What this is

A homelab caching proxy: one .NET 11 ASP.NET Core app in one Docker container.

- **Proxy port 3128**: forward HTTP proxy. Plain HTTP is cached; HTTPS
  (`CONNECT`) is tunnelled and logged, or decrypted and cached for devices
  with TLS interception on (opt-in, `HLCacher__Tls__Enabled=true`).
- **Web port 8080**: dashboard (static files in `wwwroot`), JSON API under
  `/api/...`, Docker registry mirror (`/v2/...`), GitHub mirror
  (`/github/...`, `/github-raw/...`), PAC file (`/proxy.pac`, `/wpad.dat`),
  CA download (`/ca.crt`, `/ca.mobileconfig`).
- Every request is logged to SQLite and shown on the dashboard.

Background and rationale: [docs/PLAN.md](docs/PLAN.md) (architecture) and
[docs/TLS-INTERCEPTION.md](docs/TLS-INTERCEPTION.md) (TLS design, phases
T0–T3). User-facing setup lives in [README.md](README.md).

## Layout

```
src/HLCacher/
  Program.cs          Kestrel listeners, DI, endpoint mapping
  Proxy/              ForwardProxyMiddleware (proxy port), ConnectTunnel (CONNECT + TLS hand-off)
  Caching/            CachingFetcher (shared by every path), CachePolicy, CacheStore, eviction,
                      runtime settings; Blobs/ = IBlobStore with Local and S3 backends
  Storage/Database.cs SQLite schema; new columns are added by an ALTER TABLE helper on startup
  Analytics/          RequestLogger (background queue), dashboard queries + endpoints
  Upstreams/          Docker registry and GitHub pull-through
  Pac/                PAC generator and bypass list
  Web/                CrossSiteGuard: refuses browser writes to /api from another origin
  Tls/                handshake observer, certificate probe, CA + leaf minting, TlsInterceptor
                      (incl. Http2Pipeline), PinningDetector, passthrough-seeds.json
  Devices/            device identification (proxy username, profile ports, IP rules), modes, Apple profile
  wwwroot/            dashboard pages: index, settings, bypass, devices, certificates (plain HTML/JS, no build step)
deploy/kubernetes/    kustomize manifests (one pod, RWO volume, LoadBalancer Service); settings in hlcacher.env
scripts/setup-*       client setup, one script per OS; run for real by .github/workflows/client-scripts.yml.
                      They read /healthz, /api/tls, /api/bypass and /ca.crt, so changing those can break them
tests/HLCacher.Tests/ xunit tests; S3BlobStoreTests need a real Garage (tests/garage/run-garage.sh)
```

## Build, test, run

```sh
dotnet build
dotnet test
HLCacher__DataPath=./data HLCacher__ProxyPort=13128 HLCacher__WebPort=18080 \
  dotnet run --project src/HLCacher
cp docker-compose.yml.example docker-compose.yml   # local, gitignored
docker compose up -d --build   # the real thing; data in the hlcacher-data volume
```

- Run from the repo root with `--project` (or from `src/HLCacher`) so
  `wwwroot` is found.
- To try interception locally add `HLCacher__Tls__Enabled=true`, then use
  `curl -x http://me@localhost:13128 --cacert data/ca/ca.crt https://...`
  after setting device `user:me` to **All** on the Devices page.
- `HLCacher__AllowLoopbackTargets=true` lets the proxy reach localhost (only
  for local testing; by default loopback targets get a 502).
- CI (`.github/workflows/ci.yml`): `test` (build + all tests, with a Garage
  bucket so the S3 tests really run) and `docker` (image build + a smoke test
  of the running container, for both `Dockerfile` (Ubuntu chiseled, `:latest`)
  and the experimental `Dockerfile.alpine` (`:alpine`)). A `kubernetes` job deploys `deploy/kubernetes` to a kind cluster with the
  built image and smoke tests it. Keep them green. On
  `main` it publishes on every push and again weekly (schedule, pulling fresh
  base images) so upstream fixes land without a code change. Change the two
  Dockerfiles together; the Kubernetes manifests assume the image's app user
  is uid 1654 (the .NET images' `APP_UID`) and that it runs with a read-only root. Dependabot
  (`.github/dependabot.yml`) opens weekly PRs for NuGet, the Dockerfile's base
  images and the workflow's actions.
- Security scans report to the repo's Security tab:
  `codeql.yml` (C#, JS, workflows; `security-extended`, build-mode none) and
  `image-scan.yml` (Grype on both images, separate categories, weekly too; reports only, never
  fails the build). The repo is public:
  keep details of an unfixed, exploitable finding out of commits, PRs and
  issues. Third-party actions in security jobs are pinned to a commit and kept
  away from the ghcr.io publishing credentials.

### On Tiernan's Mac

Tiernan runs it with OrbStack (`docker compose`) and points the macOS system
proxy (or the PAC file) at it. Three gotchas:

- **Run the tests in Docker, not with the Mac's `dotnet test`.** macOS .NET
  has no server-side TLS 1.3, so three `TlsTests` fail natively. This runs
  them on Linux like CI (source mounted read-only, build output in the
  container, NuGet cache in a volume):

  ```sh
  docker run --rm -v "$PWD":/src:ro -v hlcacher-nuget:/root/.nuget/packages \
    -w /src mcr.microsoft.com/dotnet/sdk:11.0 dotnet test --artifacts-path /tmp/artifacts
  ```

- **OrbStack's own proxy setting must be off** (Settings → Network → Proxy).
  Otherwise HLCacher's upstream traffic loops back into itself and every
  CONNECT fails with "Connection refused". Check this first for any
  "everything is refused" report.
- Docker NAT makes every client look like one IP, so devices are told apart
  by proxy username (`http://name@host:3128`) or profile ports, not by IP.

**Debugging a live report** (e.g. "HTTPS isn't being intercepted"): check
what the Mac actually uses (`scutil --proxy`; a bare `/proxy.pac` hands out
3128, `?mode=all` hands out the profile port), then the running container:
`docker logs hlcacher`, `curl localhost:8080/api/devices` (effective mode,
mode source, `caState`) and `curl 'localhost:8080/api/requests?limit=20'`
(`source` `tunnel` vs `intercept`). For the reason behind each decision, run
with `Logging__LogLevel__HLCacher=Debug`: it logs every request and every
CONNECT's mode, mode source and intercept/tunnel reason. The image is chiseled
(no shell), so `docker exec hlcacher sh` fails; to check what the container
sees, borrow its network: `docker run --rm --network container:hlcacher busybox
nslookup <host>` (or `wget`), and its volume: `-v hlcacher-data:/d busybox ls -ln /d`.

### In a cloud container

No dotnet by default, and Ubuntu's apt has no `dotnet-sdk-11.0` yet (the
dot.net install script is blocked by the egress proxy). Start `dockerd` by
hand and run the build and tests in `mcr.microsoft.com/dotnet/sdk:11.0`, as on
the Mac above; Docker Hub pulls of `dxflrs/garage` work, `minio/minio`
does not.

## Decisions to respect

- HTTPS is tunnelled by default. Interception is opt-in per device (modes
  Off / Allowlist / All, default Off), only possible when `Tls:Enabled` is
  set in config, and only for clients that trust the HLCacher CA.
- Upstream certificates are always validated; if validation fails the
  connection is tunnelled so the client sees the real cert. No "ignore
  upstream errors" switch.
- Requests with `Authorization` or cookies are never cached. The request log
  stores URL and metadata only, never bodies or headers, including for
  decrypted traffic.
- The CA key stays in `/data/ca` (0600) and is never served.
- No dashboard login for now (Tiernan's call). Don't add auth unless asked.
  Cross-origin browser writes to `/api` are refused instead; keep new
  state-changing endpoints under `/api` so the guard covers them.
- The PAC bypass list and the TLS passthrough list are separate things.
  The proxy itself doesn't enforce the bypass list; it only shapes PAC clients.
- Learned passthrough entries are host-wide and kept forever by default
  (`Tls:LearnedExpiryDays` to expire).
- Storage: SQLite (cache index + request log) plus a blob store. Local disk
  is the default; S3 (Garage/MinIO) is optional. New backends go behind
  `IBlobStore`. Dashboard-saved settings override config until reset.

## Conventions

- Match the surrounding code: file-scoped namespaces, `sealed` classes,
  minimal APIs grouped in static `Map...()` extension methods per feature
  (`MapPac`, `MapDashboardApi`, ...), sparse comments
  that explain why.
- Schema changes: add to the `CREATE TABLE IF NOT EXISTS` script and, for
  existing databases, to the `AddedColumns` list in `Database.cs`. No migrations
  framework.
- Dashboard is plain HTML/JS/CSS served with `Cache-Control: no-cache`; no
  bundler. Support light and dark themes like the existing pages.
- Update README.md for anything user-visible (new env var, client setup) and
  the design docs when a decision changes or a phase lands.
- Work on a branch and open a PR to `main`; Tiernan merges. Commit messages
  are short imperative summaries ("Speak HTTP/2 to clients on decrypted
  connections").
