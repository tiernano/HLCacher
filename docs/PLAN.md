# HLCacher architecture plan

HLCacher is a caching service for a homelab. It caches Linux package updates
(apt), Windows Update content fetched over HTTP, Docker images, GitHub
downloads and general HTTP traffic. Every request that passes through it is
logged and can be explored on a built-in dashboard.

## Goals

- One .NET 10 (ASP.NET Core / Kestrel) process, shipped as one Docker image.
- Two listening ports:
  - **Proxy port** (default `3128`): a standard forward HTTP proxy. Clients
    point `http_proxy` (apt, Windows, browsers, scripts) at it. Plain HTTP
    responses are cached; `CONNECT` (HTTPS) is tunnelled and logged.
  - **Web port** (default `8080`): the dashboard and its JSON API, plus
    pull-through endpoints that clients use *instead of* an upstream:
    a Docker registry mirror (`/v2/...`) and GitHub download mirrors
    (`/github/...`, `/github-raw/...`).
- Everything that goes through the app is logged with enough detail to answer
  "what is being downloaded, by whom, and how much did the cache save?".
- Zero external dependencies to run: storage is the local filesystem plus a
  single SQLite database, both on one mounted volume (`/data`).

## Non-goals (for now)

- TLS interception (MITM) of HTTPS traffic in the first phases; it comes
  later as an opt-in, per-host mode.
- Being a full registry (no pushes) or a general-purpose CDN.
- Multi-node / clustered caching.

## High-level layout

```
                +------------------------- HLCacher container -------------------------+
 apt / WU /     |  :3128  ConnectTunnel (connection middleware)  -- CONNECT --> TCP tunnel |
 browsers  ---->|         ForwardProxyMiddleware (absolute-form GET/HEAD/...)              |
                |                     |                                                    |
 docker /       |  :8080  /v2/...     RegistryEndpoints --+                                |
 containerd --->|         /github/... GitHubEndpoints ----+--> CachingFetcher --> upstream |
 curl/scripts   |         /, /api/... Dashboard + API     |        |                       |
                |                                         |        v                       |
                |                      CacheStore (files /data/cache + SQLite index)       |
                |                      RequestLogger (SQLite /data/hlcacher.db)            |
                +--------------------------------------------------------------------------+
```

Both ports are served by the same Kestrel instance. The request pipeline
branches on `Connection.LocalPort`, so proxy-port requests never reach the
dashboard routes and vice versa.

## Components

### Proxy port

- **ConnectTunnel** is a Kestrel *connection* middleware on the proxy
  listener. It peeks at the first bytes of each connection; if the request is
  `CONNECT host:port`, it opens a TCP connection upstream, replies
  `200 Connection Established` and pumps bytes both ways, then logs host,
  bytes in/out and duration. Anything else is handed to the normal HTTP
  pipeline. (Kestrel parses `CONNECT` but gives no way to take over the raw
  stream from the HTTP layer, so this has to happen below it.) Allowed target
  ports are configurable (default `443`).
- **ForwardProxyMiddleware** handles absolute-form requests
  (`GET http://host/path HTTP/1.1`). `GET`/`HEAD` without `Authorization` or `Cookie`
  go through the CachingFetcher; everything else is streamed through
  unchanged and logged as a bypass. Hop-by-hop and `Proxy-*` headers are
  stripped, a `Via` header is added and used for loop detection.

### Web port

- **Registry mirror** (`/v2/...`): implements the read side of the OCI
  distribution API (`GET /v2/`, `GET|HEAD /v2/<name>/manifests/<ref>`,
  `GET|HEAD /v2/<name>/blobs/<digest>`). Default upstream is Docker Hub; other
  registries are selected with containerd's `?ns=ghcr.io` query parameter, so
  one HLCacher can mirror Docker Hub, GHCR, Quay, etc. Upstream auth follows
  the standard `WWW-Authenticate: Bearer realm=...` challenge, with tokens
  cached per scope. Optional Docker Hub credentials raise the pull rate limit.
  Docker clients use it via `registry-mirrors` in `daemon.json`;
  containerd/k3s via `hosts.toml`; or directly as
  `docker pull hlcacher:8080/library/nginx`.
- **GitHub mirror**: `/github/<path>` proxies `https://github.com/<path>`
  (release assets, archives) and `/github-raw/<path>` proxies
  `https://raw.githubusercontent.com/<path>`. Redirects to GitHub's signed
  object URLs are followed server-side and the result is cached under the
  original, stable URL. An optional token raises rate limits.
- **Dashboard** (`/`): static HTML/JS served from `wwwroot`, no external CDN
  (works on an offline LAN). Backed by `/api/stats/*`, `/api/requests` and
  `/api/cache/*`.
- **Health**: `/healthz` (database, plus the S3 bucket when used) and
  Prometheus `/metrics` (request counters since startup, cache gauges).

### CachingFetcher (shared by all paths)

1. Look up the cache key. Fresh hit: serve from disk (range requests and
   client conditional requests are handled by ASP.NET's file result).
2. Stale hit with validators: conditional request upstream
   (`If-None-Match` / `If-Modified-Since`). `304` refreshes the expiry;
   `200` replaces the entry.
3. Miss: take a per-key lock (so N clients pulling the same layer cause one
   upstream download), fetch, and *tee* the body to the client and to a temp
   file. On success the temp file is atomically moved into place and indexed.
   If the client disconnects, the download continues so the cache still fills.
4. Range request on a miss (common for Windows Update / Delivery
   Optimization): pass the range through uncached and start a background fill
   of the whole object so the next request is a hit.

Every outcome is reported to the RequestLogger as `HIT`, `MISS`,
`REVALIDATED`, `BYPASS` or `TUNNEL`.

### Cache policy

Rules are chosen from the request URL, then the upstream response decides
whether it can be stored. Specific rules override upstream cache headers
because package mirrors often send unhelpful ones.

| Traffic | Match | Rule |
|---|---|---|
| apt | `/pool/**/*.deb\|udeb\|ddeb` | immutable, 365 days |
| apt | `/dists/**/by-hash/**` | immutable, 365 days |
| apt | other `/dists/**` (`InRelease`, `Packages.xz`, ...) | revalidate after 5 min |
| Windows Update | `*.windowsupdate.com`, `*.update.microsoft.com`, `*.delivery.mp.microsoft.com`, `download.microsoft.com`; `.cab .msu .psf .esd .exe .msi .msix .appx` | immutable, 90 days |
| Windows Update | other files on those hosts | bypass |
| Docker | blobs, manifests by digest | immutable, 365 days (key shared across repos) |
| Docker | manifests by tag | revalidate after 5 min |
| GitHub | `releases/download/**` | immutable, 30 days |
| GitHub | archives, raw by commit SHA | immutable, 365 days |
| GitHub | archives / raw by branch or tag | revalidate after 1 hour |
| Everything else | — | standard HTTP: honour `no-store`/`private`/`max-age`/`Expires`, heuristic of 10% of `Last-Modified` age (max 1 day), never store `Set-Cookie`, `Vary` (other than `Accept-Encoding`) or authorised requests |

Only `200` responses are stored. A per-object size cap (default 20 GB)
prevents runaway entries.

### Storage

- **Blobs**: behind `IBlobStore`, named `<aa>/<bb>/<sha256(key)>`. A blob is
  only visible once its write commits, so a crash never leaves a partial
  object in place; leftovers are cleaned up at startup.
  - `local` (default): `/data/cache/<name>`, written to `/data/cache/tmp` and
    renamed on commit. Served with sendfile.
  - `s3`: any S3-compatible bucket (Garage, MinIO, AWS) under a key prefix.
    Bodies stream up as a multipart upload while they download (one part in
    flight while the next fills; small bodies are a single PUT), and are read
    back with ranged GETs so Range requests don't fetch the whole object.
    Abandoned multipart uploads are aborted at startup.
  - Cache operations never break a download: if storage fails the body is
    still streamed to the client, just not cached.
- **Index + analytics**: one SQLite database, `/data/hlcacher.db` (WAL mode),
  accessed through `Microsoft.Data.Sqlite`.
  - `cache_entries`: key, url, blob path, size, status, selected response
    headers (JSON), category, stored/expires/last-access timestamps, hit count.
  - `requests`: timestamp, source (proxy / tunnel / registry / github),
    client IP, method, host, URL, status, cache result, category, bytes from
    cache, bytes from upstream, duration, content type.
- **Eviction**: a background service runs LRU eviction on `last_access`
  when the total exceeds the max cache size, down to 90% of the limit. It
  runs every 5 minutes, after each stored object, and when the limit changes.
- **Settings**: max cache size, max file size and the storage backend are
  editable on the dashboard's Settings page (`GET/PUT /api/settings`,
  `POST /api/settings/test-storage`, `POST /api/settings/reset`), saved as JSON
  in the `settings` table, and override the config file until reset. A new
  S3 backend is checked (write, read back, delete a test object) before it is
  saved; switching backend empties the index and deletes the old blobs in the
  background. The S3 secret key is never returned by the API.
- **Retention**: request log rows older than `LogRetentionDays` (default 30)
  are deleted hourly.

SQLite keeps the container self-contained and is plenty for a homelab's
request volume; writes are batched through a channel by a background writer
so logging never blocks a request.

### Dashboard and analytics

- Summary tiles for a chosen window (1h / 24h / 7d / 30d): requests, hit
  ratio, bytes served, bytes saved (served from cache), cache size and
  entry count.
- Traffic over time (requests and bytes per hour, hits vs misses).
- Breakdown by category (apt, Windows Update, Docker, GitHub, other) and by
  source.
- Top hosts and top clients.
- Live table of recent requests, auto-refreshing.

API:

| Endpoint | Returns |
|---|---|
| `GET /api/stats/summary?hours=24` | totals, hit ratio, bytes saved, cache size |
| `GET /api/stats/timeseries?hours=24` | per-hour requests / bytes / hits |
| `GET /api/stats/categories?hours=24` | per-category counts and bytes |
| `GET /api/stats/hosts?hours=24` | top upstream hosts |
| `GET /api/stats/clients?hours=24` | top client IPs |
| `GET /api/requests?limit=100` | most recent requests |
| `GET /api/cache/entries?limit=100` | largest / most-hit cache entries |

### Configuration

Standard ASP.NET configuration (`appsettings.json`, then environment
variables with `HLCacher__` prefix):

| Key | Default |
|---|---|
| `ProxyPort` | `3128` |
| `WebPort` | `8080` |
| `DataPath` | `/data` |
| `MaxCacheSizeMb` | `102400` (100 GB) |
| `MaxObjectSizeMb` | `20480` |
| `LogRetentionDays` | `30` |
| `AllowConnect` / `ConnectPorts` | `true` / `[443]` |
| `Registry:Username` / `Registry:Password` | unset (Docker Hub creds) |
| `GitHub:Token` | unset |
| `Storage:Backend` | `local` (or `s3`) |
| `Storage:S3:Endpoint` / `Bucket` / `Region` / `AccessKey` / `SecretKey` | unset / unset / `us-east-1` / unset / unset |
| `Storage:S3:Prefix` / `PartSizeMb` / `ForcePathStyle` | `hlcacher` / `16` / `true` |

### Container

- Multi-stage `Dockerfile`: `mcr.microsoft.com/dotnet/sdk:10.0` build,
  `mcr.microsoft.com/dotnet/aspnet:10.0` runtime, runs as the non-root `app`
  user, `VOLUME /data`, exposes `3128` and `8080`.
- `docker-compose.yml` with the volume and both ports.
- GitHub Actions CI: build, test, build the image.

## Client setup (to be documented in the README)

- **apt**: `/etc/apt/apt.conf.d/01proxy` with
  `Acquire::http::Proxy "http://hlcacher:3128";`
  (HTTPS sources tunnel through and aren't cached; use `http://` mirrors to
  benefit.)
- **Windows Update**: `netsh winhttp set proxy hlcacher:3128` or GPO / WSUS
  proxy settings. WU content is served over HTTP and is cacheable.
- **Docker**: `"registry-mirrors": ["http://hlcacher:8080"]` and
  `"insecure-registries": ["hlcacher:8080"]` in `daemon.json`.
- **containerd / k3s**: `hosts.toml` per registry pointing at
  `http://hlcacher:8080` (HLCacher reads the `ns` parameter).
- **GitHub**: replace `https://github.com/` with
  `http://hlcacher:8080/github/` in download URLs.

## Delivery phases

1. **Scaffold (this PR)**: solution, both ports, forward proxy with caching
   and CONNECT tunnelling, registry and GitHub pull-through, SQLite cache
   index and request log, eviction, basic dashboard, Dockerfile, compose, CI,
   unit tests for cache policy and store.
2. **Hardening**: integration tests against a fake upstream, client IP
   allow-list for the proxy port (avoid an open proxy), dashboard auth,
   Prometheus `/metrics`, cache purge UI, structured logs.
3. **Depth**: apt-specific niceties (mirror aliasing so `gb.archive.ubuntu.com`
   and `archive.ubuntu.com` share entries), Windows Update range-fill tuning,
   more registries and package ecosystems (npm, PyPI, NuGet) as pull-through
   endpoints, opt-in per-host TLS interception
   (generate a HLCacher CA, mint leaf certs per allowed host, cache the
   decrypted responses through the same CachingFetcher), with automatic
   pinning detection. Designed in [TLS-INTERCEPTION.md](TLS-INTERCEPTION.md).

## Open questions

1. ~~HTTPS through the proxy port.~~ **Decided:** tunnel `CONNECT` without
   caching for now. Opt-in, per-host TLS interception (a HLCacher CA that
   clients choose to trust, enabled only for listed hosts) is planned for
   phase 3.
2. **Storage backend.** SQLite + filesystem keeps it one container. Postgres
   (or ClickHouse for analytics) would only matter at much higher volume.
3. **Access control.** Should the proxy port restrict clients to LAN subnets,
   and should the dashboard require a login?
4. **Cache size.** Default cap is 100 GB; adjust to the target disk.
