# Docker image pulls through HLCacher

HLCacher's web port (8080) is a read-only registry that fetches what it doesn't
have. Image layers are kept, so the second machine to pull an image gets it
from the LAN. This needs neither the proxy port nor the HLCacher CA.

Replace `hlcacher` with your server's name or address everywhere below.

## The quick way

The [setup scripts](../README.md#setup-scripts) find Docker and do the steps
on this page. To see what they would change first:

```sh
sudo ./scripts/setup-linux.sh --server hlcacher --dry-run
```

## What is cached

| You pull | Goes through HLCacher? |
|---|---|
| `alpine`, `grafana/grafana` (Docker Hub) | Yes, once `registry-mirrors` is set |
| `ghcr.io/...`, `quay.io/...`, `mcr.microsoft.com/...` | Only if you [put HLCacher in the name](#other-registries). Docker uses mirrors for Docker Hub alone |
| Private images | Not cached. For a private Docker Hub image, Docker falls back to Docker Hub with your login |

If HLCacher is down, Docker Hub pulls go straight to Docker Hub. Images with
HLCacher in their name have no such fallback.

## Set it up by hand

Add both keys to Docker's configuration, keeping whatever else is there:

```json
{
  "registry-mirrors": ["http://hlcacher:8080"],
  "insecure-registries": ["hlcacher:8080"]
}
```

`registry-mirrors` covers Docker Hub. `insecure-registries` allows plain HTTP
for images with `hlcacher:8080/` in their name.

| Docker | File | Apply it |
|---|---|---|
| Linux | `/etc/docker/daemon.json` | `sudo systemctl reload docker` (containers keep running) |
| Docker Desktop (Mac, Windows) | `~/.docker/daemon.json`, or Settings > Docker Engine | Restart Docker Desktop |
| OrbStack | `~/.orbstack/config/docker.json`, or Settings > Docker | `orb restart docker` |
| Colima | `docker:` in `~/.colima/default/colima.yaml` | `colima restart` |
| Docker Engine on Windows | `C:\ProgramData\docker\config\daemon.json` | `Restart-Service docker` |

On Linux, check the file before you reload:

```sh
sudo dockerd --validate --config-file /etc/docker/daemon.json
```

## Check that it works

```sh
docker info --format '{{.RegistryConfig.Mirrors}}'   # [http://hlcacher:8080/]
docker pull alpine
```

The pull shows up on the dashboard under "Recent requests". To see the cache
at work, remove the image (`docker rmi alpine`) and pull again: the layers are
now a `HIT`. If nothing shows up, Docker fell back to Docker Hub; check that
the machine reaches `curl http://hlcacher:8080/v2/`.

## Other registries

Put HLCacher in front of the full image name:

```sh
docker pull hlcacher:8080/ghcr.io/home-assistant/home-assistant:stable
docker pull hlcacher:8080/quay.io/prometheus/prometheus:latest
```

This works in Compose files and in a Dockerfile's `FROM` too. Docker treats it
as a different image from `ghcr.io/...`; the layers are shared on disk.

## Docker Hub's pull limit

Without a login, everything HLCacher fetches from Docker Hub counts against
your internet address. Give HLCacher a Docker Hub access token with
`HLCacher__Registry__Username` and `HLCacher__Registry__Password`; use a token
that can only read public repositories, because everyone who can reach HLCacher
pulls with it.

## If Docker already uses a proxy

A proxy for the Docker daemon (`proxies` in `daemon.json`, or `HTTP_PROXY` in a
systemd drop-in) is separate from the mirror. With both, add `hlcacher` to
`no-proxy`, or Docker asks the proxy for the mirror. You don't need the proxy
for caching: through it, pulls are only tunnelled unless HLCacher decrypts
them. Changes to it need a Docker restart, not a reload.

## Not the Docker daemon

**`docker buildx` with a `docker-container` builder** has its own settings. The
default builder uses the daemon's. Put this in `buildkitd.toml` and create the
builder with `docker buildx create --use --config buildkitd.toml`:

```toml
[registry."docker.io"]
  mirrors = ["hlcacher:8080"]
[registry."hlcacher:8080"]
  http = true
```

**k3s**: `/etc/rancher/k3s/registries.yaml` on every node, then restart k3s.
Unlike Docker, this works for any registry without changing image names:

```yaml
mirrors:
  docker.io:
    endpoint: ["http://hlcacher:8080"]
  ghcr.io:
    endpoint: ["http://hlcacher:8080"]
```

**containerd**: see the [README](../README.md#point-clients-at-it).

**Podman**: a file in `/etc/containers/registries.conf.d/`:

```toml
[[registry]]
location = "docker.io"
[[registry.mirror]]
location = "hlcacher:8080"
insecure = true
```
