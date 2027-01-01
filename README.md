# HLCacher

[![CI](https://github.com/tiernano/hlcacher/actions/workflows/ci.yml/badge.svg)](https://github.com/tiernano/hlcacher/actions/workflows/ci.yml)

A caching service for the homelab. One .NET 11 container that caches apt
packages, Windows Update content, Docker images, GitHub downloads and general
HTTP traffic, logs every request, and shows it all on a dashboard.

| Port | What it does |
|---|---|
| `3128` | Forward HTTP proxy. Plain HTTP is cached; HTTPS (`CONNECT`) is tunnelled and logged. |
| `8080` | Dashboard (`/`), JSON API (`/api/...`), Docker registry mirror (`/v2/...`) and GitHub mirror (`/github/...`, `/github-raw/...`). |

See [docs/PLAN.md](docs/PLAN.md) for the architecture and roadmap.

> [!WARNING]
> HLCacher is for a trusted home network only. The dashboard and API have no
> login, and port 3128 is an open proxy for anyone who can reach it. Never
> publish ports 3128, 8080 or any TLS profile port to the internet. See
> [SECURITY.md](SECURITY.md) for the threat model and how to report a
> vulnerability.

HLCacher was written mostly by [Claude](https://claude.com/claude-code)
(Anthropic's AI coding assistant) and reviewed by me, Tiernan. Issues and pull
requests are welcome; it's a homelab project, so replies may be slow.

## Run it

```sh
cp docker-compose.yml.example docker-compose.yml   # then edit to taste
docker compose up -d --build
```

Cache blobs and the SQLite database live in the `/data` volume. Open
`http://<host>:8080/` for the dashboard. If you put the dashboard behind a
reverse proxy, pass the original `Host` header through: API changes from a
browser are refused when their `Origin` doesn't match it.

Or skip the build: every push to `main` publishes
`ghcr.io/tiernano/hlcacher:latest` (and `:sha-<commit>`) for amd64 and arm64,
and a weekly rebuild (Mondays) republishes it with the latest base image fixes.
In `docker-compose.yml`, replace `build: .` with
`image: ghcr.io/tiernano/hlcacher:latest`. The image is public; no login is
needed to pull it.

An experimental Alpine-based image is published alongside it as `:alpine`
(and `:alpine-sha-<commit>`), built from `Dockerfile.alpine`. It runs the same
app as a non-root user with ICU and time zone data; unlike the default image it
has a shell, so `docker exec -it hlcacher sh` works. `:latest` stays on
Ubuntu chiseled.

Settings (environment variables, defaults in brackets):

| Variable | Meaning |
|---|---|
| `HLCacher__ProxyPort` [3128] / `HLCacher__WebPort` [8080] | Listening ports |
| `HLCacher__MaxCacheSizeMb` [102400] | LRU eviction kicks in above this |
| `HLCacher__MaxObjectSizeMb` [20480] | Larger objects are passed through uncached |
| `HLCacher__Storage__Backend` [local] | `local` (the `/data` volume) or `s3` |
| `HLCacher__Storage__S3__Endpoint`, `__Bucket`, `__Region` [us-east-1], `__AccessKey`, `__SecretKey`, `__Prefix` [hlcacher], `__PartSizeMb` [16], `__ForcePathStyle` [true] | S3-compatible bucket for `s3` storage |
| `HLCacher__LogRetentionDays` [30] | Request log retention |
| `HLCacher__AllowConnect` [true], `HLCacher__ConnectPorts__0` [443] | HTTPS tunnelling |
| `HLCacher__AllowLoopbackTargets` [false] | Allow proxying to `localhost`/`127.0.0.1` (only useful for local testing) |
| `HLCacher__Registry__Username` / `__Password` | Docker Hub login, raises pull limits |
| `HLCacher__GitHub__Token` | GitHub token, raises rate limits |
| `HLCacher__Apt__Upstreams__ubuntu` (or `__debian`, `__ubuntu-ports`, `__proxmox`) | Preferred apt mirror, e.g. `http://ie.archive.ubuntu.com/ubuntu`; see [apt](#point-clients-at-it) |
| `HLCacher__Apt__Mirrors__ubuntu__0` | Extra (non-official) mirrors of an archive, as base URLs |
| `Logging__LogLevel__HLCacher` [Information] | `Debug` logs every request and each HTTPS decision (intercept or tunnel, and why); see [Logs](#logs) |

### Run it on Kubernetes

[`deploy/kubernetes`](deploy/kubernetes) has kustomize manifests for a single
pod with a persistent volume:

```sh
kubectl apply -k deploy/kubernetes
kubectl -n hlcacher get service hlcacher   # EXTERNAL-IP is the address for clients and the dashboard
```

That creates the `hlcacher` namespace, a 60 GiB `ReadWriteOnce` volume for
`/data`, the Deployment (`ghcr.io/tiernano/hlcacher:latest`, non-root,
read-only root filesystem) and a `LoadBalancer` Service with ports 3128 and
8080. Things to know:

- **One replica.** The cache index is SQLite on the volume, so the Deployment
  uses `Recreate` and must not be scaled up.
- **Block storage for the volume** (local-path, Longhorn, Ceph RBD), not NFS or
  SMB: SQLite's locking isn't safe there. To keep the cache on a NAS, use the
  [S3 backend](#storage-backends) and a small volume.
- **Client IPs.** The Service uses `externalTrafficPolicy: Local` so HLCacher
  sees each client's own address (for the request log and device rules by IP).
  It needs a load balancer such as MetalLB or k3s's built-in ServiceLB. With a
  `NodePort` Service instead, set `HLCacher__Pac__ProxyAddress` to a node's
  address and the proxy's node port so the PAC file hands out the right one.
- **Settings** go in [`hlcacher.env`](deploy/kubernetes/hlcacher.env)
  (the variables in the table above); editing it and re-applying restarts the
  pod. Secrets go in an optional Secret the pod also reads:

  ```sh
  kubectl -n hlcacher create secret generic hlcacher-secrets \
    --from-literal=HLCacher__GitHub__Token=... \
    --from-literal=HLCacher__Registry__Password=...
  ```

- **Dashboard behind an Ingress**: fine, as long as it passes the original
  `Host` header (ingress-nginx and Traefik do). The proxy port is not HTTP an
  Ingress can route, so keep it on the Service.
- **TLS profile ports** (`HLCacher__Tls__ProfilePorts__3129`) need the same
  port number as a `containerPort` and a Service port (commented out in the
  manifests), because the mode comes from the port the pod sees.
- `/healthz` drives the startup and readiness probes; the pod carries
  `prometheus.io/*` annotations for `/metrics`.

To change the volume size, storage class or Service type, keep your own
kustomization that points at this folder and patches it, for example:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - https://github.com/tiernano/hlcacher//deploy/kubernetes?ref=main
patches:
  - target: { kind: PersistentVolumeClaim, name: hlcacher-data }
    patch: |
      - op: replace
        path: /spec/resources/requests/storage
        value: 200Gi
      - op: add
        path: /spec/storageClassName
        value: longhorn
configMapGenerator:
  - name: hlcacher
    behavior: merge
    literals:
      - HLCacher__MaxCacheSizeMb=184320   # keep it below the volume size
```

### Logs

HLCacher logs to the console, one line per entry with a UTC timestamp:
`docker logs -f hlcacher`. Set `Logging__LogLevel__HLCacher=Debug` (commented
out in `docker-compose.yml.example`) to also get:

- every request: source, URL, device, status, cache result, bytes and time
  (the same as the dashboard's request log);
- every `CONNECT`: the device, its TLS mode and where the mode came from, and
  whether it was intercepted or tunnelled and why;
- upstream failures that are otherwise only counted as errors.

Debug is chatty; switch it back off once you've found what you were after.

### Monitoring

- `GET :8080/healthz` returns `200 {"status":"ok"}` when the database answers
  and, with S3 storage, the bucket does too (a read-only HEAD, 5 second
  timeout). Otherwise it returns `503` with the error. The image has no shell or
  curl, so do the check from outside (Uptime Kuma, a load balancer) rather than
  with a Docker `HEALTHCHECK`.
- `GET :8080/metrics` serves Prometheus text format:
  `hlcacher_requests_total{source,result}` and
  `hlcacher_served_bytes_total{from="cache"|"upstream"}` (counters since
  startup), plus the gauges `hlcacher_cache_entries`, `hlcacher_cache_bytes` and
  `hlcacher_cache_limit_bytes`.

The cache size, max file size and storage backend can also be changed at
runtime on the dashboard's **Settings** page. Saved settings are kept in the
database and override the variables above until you press "Reset to config
file defaults".

### Storage backends

Local disk is the default and the fastest option for a single box: the
kernel's page cache already keeps hot files in RAM.

An S3-compatible bucket ([Garage](https://garagehq.deuxfleurs.fr/),
[MinIO](https://min.io/), AWS) is useful when the cache should live on a NAS
or a bigger disk than the HLCacher host has. Bodies are streamed into the
bucket as a multipart upload while they download (each in-progress download
holds up to two parts in memory), only appear once complete, and range
requests read just the bytes asked for. The SQLite index and request log stay
in `/data`.

For Garage, create a bucket and key and allow the key on the bucket, then use
region `garage` (Garage's default `s3_region`) and keep path-style URLs on.

To move an existing cache into a bucket (or back), pick the new storage on
the **Settings** page and keep "Move the cached files" ticked. HLCacher
copies every cached file across while it keeps serving from the old storage,
shows progress on the page, then switches; files that were cached or
re-downloaded during the copy are fetched again later. Without moving,
switching backend empties the cache. Either way the old storage's files are
deleted in the background afterwards. If the bucket goes away, downloads keep working, they just
aren't cached.

## Point clients at it

Replace `hlcacher` with the host running the container.

### Setup scripts

One script per OS in [`scripts`](scripts) looks at what the machine has and
points it at HLCacher. Each replaces an earlier proxy, keeps a copy of what it
changes, and can be run again, for example to move to a new server. Start with
a dry run, which changes nothing:

```sh
# Linux
curl -fsSLO https://raw.githubusercontent.com/tiernano/HLCacher/main/scripts/setup-linux.sh
bash setup-linux.sh --server hlcacher --dry-run
sudo bash setup-linux.sh --server hlcacher

# macOS (without sudo; it asks when it needs to)
curl -fsSLO https://raw.githubusercontent.com/tiernano/HLCacher/main/scripts/setup-macos.sh
bash setup-macos.sh --server hlcacher --dry-run
bash setup-macos.sh --server hlcacher
```

```powershell
# Windows, in an elevated PowerShell
curl.exe -fsSLO https://raw.githubusercontent.com/tiernano/HLCacher/main/scripts/setup-windows.ps1
powershell -ExecutionPolicy Bypass -File .\setup-windows.ps1 -Server hlcacher -DryRun
powershell -ExecutionPolicy Bypass -File .\setup-windows.ps1 -Server hlcacher
```

| | Linux | macOS | Windows |
|---|---|---|---|
| Packages and updates | apt (Debian, Ubuntu, Proxmox, ...) | - | Windows Update |
| System proxy | proxy variables, only if already set | PAC file | PAC file; proxy variables, only if already set |
| Docker Hub mirror | Docker Engine, reloaded without stopping containers | Docker Desktop, OrbStack (you restart it) | Docker Desktop, Docker Engine (you restart it) |
| HLCacher's CA | Debian, Red Hat, Arch, Alpine families (Alpine needs `bash`) | System keychain | Trusted Root store |

- **The CA** exists only when the server has
  [TLS interception](#decrypting-and-caching-https-opt-in) on; otherwise that
  step is skipped. Whoever holds its key can read this machine's HTTPS, and it
  is fetched over plain HTTP, so the script shows its fingerprint and asks.
  Compare it with the **Devices & TLS** page, or pass `--ca-fingerprint`
  (`-CaFingerprint`). Trusting it decrypts nothing until you also pick a TLS
  mode for the device. Firefox, Java and Node.js can keep their own trust lists.
- **Laptops**: the PAC file falls back to a direct connection away from home.
  apt and Windows Update don't, so use `--skip apt` or `-Skip winhttp` there.
- `--help` (`Get-Help .\setup-windows.ps1 -Detailed`) lists every option.

The rest of this section is the same by hand.

**Browsers and desktops: use the PAC file.** Set "Automatic proxy
configuration" (macOS: Settings → Network → Details → Proxies; Windows:
Settings → Network → Proxy → Use setup script) to
`http://hlcacher:8080/proxy.pac`. It sends `http://` and `https://` traffic
through HLCacher except the destinations on the bypass list, which clients
reach directly (other schemes such as `ftp://` go direct). HTTPS goes through
as a tunnel and is cached only for devices with TLS interception on. Manage the
list at `http://hlcacher:8080/bypass.html`: it starts with localhost, plain
hostnames, `*.local` and the private/link-local ranges, and has a one-click
Tailscale entry (`100.64.0.0/10` and `*.ts.net`). Changes apply the next time
clients reload the PAC file. The same URL is served as `/wpad.dat` for WPAD
auto-discovery. The page also shows the list as a `no_proxy` value for tools
that use `http_proxy` instead.

Network rules (CIDRs) match URLs that use an IP address; set
`HLCacher__Pac__ResolveHostnames=true` to also resolve hostnames in the
browser (a DNS lookup per request). If the proxy port is published on a
different port or host than the dashboard, set
`HLCacher__Pac__ProxyAddress=host:port`. By default the PAC file falls back to
DIRECT when HLCacher is down (`HLCacher__Pac__FallbackDirect`).

When you set a proxy by hand (`http_proxy` variables, apt, Windows Update),
keep `localhost, 127.0.0.1, ::1` in the bypass list (`no_proxy`).
Inside the container, localhost is HLCacher itself, so requests for your
machine's local services can't work through it; HLCacher answers them with a
502 explaining this.

If HLCacher runs on the same machine whose system proxy points at it
(Docker Desktop or OrbStack on a laptop), turn off the container runtime's
own proxy setting (OrbStack: Settings → Network → Proxy; Docker Desktop:
Settings → Resources → Proxies → manual, empty). Otherwise the runtime sends
HLCacher's upstream traffic back into HLCacher and every connection is
refused.

**apt** (`/etc/apt/apt.conf.d/01proxy`):

```
Acquire::http::Proxy "http://hlcacher:3128";
```

Machines don't need to agree on a mirror. A package or `by-hash` index
fetched from any official Ubuntu or Debian mirror (`archive.ubuntu.com`,
`gb.archive.ubuntu.com`, `security.ubuntu.com`, `deb.debian.org`,
`ftp.uk.debian.org`, ...) is cached once and served to every machine,
whichever mirror it names. Proxmox (`download.proxmox.com/debian/...`: PVE,
PBS, Ceph) is its own archive, `proxmox`; its mirrors are given as the base
that matches `http://download.proxmox.com/debian`, e.g.
`HLCacher__Apt__Mirrors__proxmox__0=http://mirror.example/proxmox/debian`. Add other mirrors with
`HLCacher__Apt__Mirrors__ubuntu__0=http://mirror.example/pub/ubuntu`. To fetch
from one fast mirror whatever the clients say, set
`HLCacher__Apt__Upstreams__ubuntu=http://ie.archive.ubuntu.com/ubuntu`: the
index files are then shared too. `security.*` hosts are never redirected,
since mirrors get security fixes later.

`http://` sources are cached. `https://` sources need their own line, and
are cached only if HLCacher decrypts them (see TLS interception below);
otherwise they are tunnelled and just logged:

```
Acquire::http::Proxy "http://buildbox@hlcacher:3128";
Acquire::https::Proxy "http://buildbox@hlcacher:3128";
```

The name before `@` (here `buildbox`) shows up on the Devices page, where
you set its TLS mode to **Allowlist** (with the mirror hosts, e.g.
`download.docker.com`, on the interception allowlist) or **All**. The client
must trust the HLCacher CA, which apt reads from the system store:

```
curl -o /usr/local/share/ca-certificates/hlcacher.crt http://hlcacher:8080/ca.crt
update-ca-certificates
```

**Windows Update** (elevated prompt):

```
netsh winhttp set proxy hlcacher:3128
```

**Docker** (`/etc/docker/daemon.json`, then `systemctl reload docker`; Docker
Desktop, checks and troubleshooting are in [docs/DOCKER.md](docs/DOCKER.md)):

```json
{
  "registry-mirrors": ["http://hlcacher:8080"],
  "insecure-registries": ["hlcacher:8080"]
}
```

`registry-mirrors` only ever applies to Docker Hub. For other registries
(`ghcr.io`, `quay.io`, ...) put the registry first:

```
docker pull hlcacher:8080/library/alpine:3.20            # Docker Hub
docker pull hlcacher:8080/ghcr.io/home-assistant/home-assistant:stable
```

Public images only: HLCacher signs in to Docker Hub (with
`HLCacher__Registry__Username`) but not to other registries.

**containerd / k3s** (`/etc/containerd/certs.d/<registry>/hosts.toml`); HLCacher
picks the upstream from the `ns` parameter containerd adds, so the same
endpoint works for `docker.io`, `ghcr.io`, `quay.io`, ...:

```toml
[host."http://hlcacher:8080"]
  capabilities = ["pull", "resolve"]
```

**GitHub downloads**: swap the prefix.

```
https://github.com/cli/cli/releases/download/v2.60.0/gh_2.60.0_linux_amd64.tar.gz
http://hlcacher:8080/github/cli/cli/releases/download/v2.60.0/gh_2.60.0_linux_amd64.tar.gz

https://raw.githubusercontent.com/owner/repo/main/install.sh
http://hlcacher:8080/github-raw/owner/repo/main/install.sh
```

Every response carries `X-Cache: HIT | MISS | REVALIDATED | STALE | BYPASS`.

## HTTPS details

HTTPS through the proxy port is tunnelled, not decrypted, but HLCacher reads
the plaintext start of each TLS handshake. It logs the server name, TLS
version and cipher suite for every connection, and the certificate where it
can see one. TLS 1.3 encrypts the certificate, so for those hosts HLCacher
makes one background handshake of its own a day to fetch it
(`HLCacher__Tls__ProbeCertificates=false` turns that off). Click a row in
"Recent requests" for a connection's details, or open **Certificates** for
every host's issuer, expiry and validation result.

### Decrypting and caching HTTPS (opt-in)

Set `HLCacher__Tls__Enabled=true` and HLCacher creates its own CA in
`/data/ca`. Then, on the **Devices & TLS** page:

1. Install the CA (`http://hlcacher:8080/ca.crt`) on each client you want
   decrypted. The page has the commands for each OS. For an iPhone or iPad,
   open `http://hlcacher:8080/ca.mobileconfig` in Safari, install the profile
   in Settings > General > VPN & Device Management, then turn on full trust
   in Settings > General > About > Certificate Trust Settings. iOS doesn't
   trust an installed root until you do that last step.
2. Pick a mode per device: **Off** (tunnel everything, the default),
   **Allowlist** (decrypt only the hosts on the interception allowlist,
   e.g. package mirrors) or **All** (decrypt everything except the
   passthrough list).

Decrypted responses go through the same cache as plain HTTP. Clients that
offer HTTP/2 (browsers, curl) get it on decrypted connections; turn that off
with `HLCacher__Tls__Http2=false`. HLCacher checks
the real server's certificate before decrypting. If that check fails, the
connection is tunnelled, so the client still sees the real certificate.

Docker's port publishing makes every client look like one IP (always on
Docker Desktop and OrbStack). To tell devices apart, use either of these:

- **A name in the proxy URL**: `http_proxy=http://buildbox@hlcacher:3128`.
  apt, curl, Docker and most tools send it. The device shows up as
  `user:buildbox`.
- **Profile ports**: extra proxy ports with a fixed mode, e.g.
  `HLCacher__Tls__ProfilePorts__3129=All` (publish 3129 too). For system
  proxy settings, `/proxy.pac?mode=all` hands out that port.

With host networking or macvlan HLCacher sees real addresses, and you can
also set modes per IP or per network.

Apps that pin their certificates refuse HLCacher's. The passthrough list
starts with known pinned hosts (Apple, Google Play/FCM, Microsoft sign-in,
messaging apps, password managers; trim with `HLCacher__Tls__SeedCategories`).
On top of that HLCacher learns: when a client rejects or drops the handshake
twice for a host, or closes three connections without a request, within 10
minutes, the host is added to the list as **Learned**. The first attempt or
two fail; the retry is tunnelled. A device that fails on 5 hosts and has never
completed a request is marked as not trusting the CA instead, and all its
HTTPS is tunnelled for an hour (`HLCacher__Tls__Detection__UntrustedRetryMinutes`,
0 = until you say), or until you press **Retry** on the Devices page. Turn
learning off with `HLCacher__Tls__AutoPassthrough=false`.

## Develop

```sh
dotnet build
dotnet test
HLCacher__DataPath=./data HLCacher__ProxyPort=13128 HLCacher__WebPort=18080 dotnet run --project src/HLCacher
```

Run from `src/HLCacher` (or use `dotnet run --project`) so the dashboard's
`wwwroot` is found. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest: running
the tests on macOS, the S3 tests, and the conventions PRs follow.

## License

[MIT](LICENSE). Use it, change it, ship it; keep the copyright notice.
