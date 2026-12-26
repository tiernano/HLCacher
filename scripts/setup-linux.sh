#!/usr/bin/env bash
# Points this Linux machine at an HLCacher server: apt, Docker, existing proxy variables, and the HLCacher CA.
# It looks at what the machine has, changes only that, and is safe to run again (also to move to a new server).
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: sudo ./setup-linux.sh --server HOST[:WEBPORT] [options]

  --server HOST[:PORT]    HLCacher's address; PORT is the dashboard port (default 8080)
  --name NAME             this machine's name on the Devices page (default: its hostname)
  --dry-run               show what would change, change nothing (works without root)
  --yes                   trust the CA without asking
  --ca-fingerprint HEX    trust the CA only if its SHA-256 fingerprint is this one
  --skip LIST             leave parts alone: apt,docker,env,ca (comma separated)
  --replace-mirrors       drop every other Docker registry mirror instead of keeping them as fallbacks
  --restart-docker        restart Docker if a change needs it (this can stop running containers)

What it does:
  apt     Debian family only: replaces any earlier apt proxy with HLCacher
  docker  uses HLCacher as Docker Hub mirror; reloads Docker, containers keep running
  env     updates proxy variables that are already set (/etc/environment, /etc/profile.d); adds none
  ca      downloads and trusts the HLCacher CA, if the server has TLS interception on
Changed files are copied to /var/backups/hlcacher/ first.
USAGE
}

server='' name='' dry=0 yes=0 fingerprint='' skip=',' replace_mirrors=0 restart_docker=0
need() { [[ $# -ge 2 && -n $2 ]] || { echo "$1 needs a value" >&2; exit 2; }; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --server) need "$@"; server=$2; shift ;;
    --name) need "$@"; name=$2; shift ;;
    --ca-fingerprint) need "$@"; fingerprint=$2; shift ;;
    --skip) need "$@"; skip=",$2,"; shift ;;
    --dry-run) dry=1 ;;
    --yes) yes=1 ;;
    --replace-mirrors) replace_mirrors=1 ;;
    --restart-docker) restart_docker=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

step() { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
warn() { printf ' ! %s\n' "$*" >&2; warnings=$((warnings + 1)); }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
skipped() { [[ $skip == *",$1,"* ]]; }
hide_passwords() { sed -E 's#(://[^/:@ ]*):[^/@ ]*@#\1:***@#g'; }
warnings=0

[[ -n $server ]] || { usage >&2; exit 2; }
server=${server#http://}; server=${server%/}
[[ $server =~ ^[A-Za-z0-9._-]+(:[0-9]+)?$ ]] || die "--server must be a host name or IPv4 address, with an optional port: $server"
host=${server%%:*}
[[ $server == *:* ]] || server=$server:8080
web=http://$server
[[ $dry == 1 || $EUID == 0 ]] || die "run this as root (sudo), or add --dry-run to see what it would do"

# Straight to the server: an old proxy setting must not get in the way.
fetch() {
  if have curl; then curl -fsS --noproxy '*' --max-time 10 "$1"
  else wget -qO- --no-proxy -T 10 "$1"; fi
}
have curl || have wget || die "curl or wget is needed"
is_hlcacher() { [[ $(fetch "${1%/}/healthz" 2>/dev/null) == *'"storage"'* ]]; }

backup_dir=/var/backups/hlcacher/$(date +%Y%m%d-%H%M%S)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# put FILE: replaces FILE with stdin if it differs, after backing it up. Sets changed=1 when it did (or would).
changed=0
put() {
  local file=$1 new=$work/new
  cat >"$new"
  changed=0
  if [[ -f $file ]] && cmp -s "$new" "$file"; then info "$file: already set"; return; fi
  changed=1
  if [[ $dry == 1 ]]; then
    info "would write $file:"
    { diff -u "$([[ -f $file ]] && echo "$file" || echo /dev/null)" "$new" || true; } | tail -n +3 | hide_passwords | sed 's/^/     /'
    return
  fi
  if [[ -f $file ]]; then
    mkdir -p "$backup_dir$(dirname "$file")"
    chmod 700 "$backup_dir"   # old proxy settings can hold passwords
    cp -p "$file" "$backup_dir$file"
    cat "$new" >"$file"       # keeps the file's owner and mode
  else
    mkdir -p "$(dirname "$file")"
    install -m 644 "$new" "$file"
  fi
  info "wrote $file"
}

step "HLCacher at $web"
is_hlcacher "$web" || die "no healthy HLCacher answers at $web/healthz; nothing was changed"
# The server knows which address it hands out for the proxy port (HLCacher__Pac__ProxyAddress, ProxyPort).
proxy_address=$(fetch "$web/api/bypass" | sed -n 's/.*"proxyAddress":"\([^"]*\)".*/\1/p')
[[ $proxy_address =~ ^[A-Za-z0-9._-]+:[0-9]+$ ]] || proxy_address=$host:3128
timeout 5 bash -c "</dev/tcp/${proxy_address%:*}/${proxy_address##*:}" 2>/dev/null ||
  die "the proxy port $proxy_address does not answer; nothing was changed"
# HLCacher shows the name before the @ on its Devices page. Letters, digits, - _ . only, 64 at most.
[[ -n $name ]] || name=$(uname -n)
name=$(printf '%s' "${name%%.*}" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-' | cut -c1-64)
proxy=http://${name:+$name@}$proxy_address
info "proxy $proxy"
# shellcheck source=/dev/null
distro=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}" || echo unknown)
info "this machine: $distro"
[[ $dry == 0 ]] || info "dry run: nothing will be changed"

# --- CA --------------------------------------------------------------------------------------------------------
setup_ca() {
  local pem=$work/ca.crt actual wanted answer target update
  if [[ $(fetch "$web/api/tls") != *'"enabled":true'* ]]; then
    info "skipped: the server has TLS interception off, so it has no CA (HLCacher__Tls__Enabled)"
    return
  fi
  if [[ -d /usr/local/share/ca-certificates ]] && have update-ca-certificates; then   # Debian family, Alpine
    target=/usr/local/share/ca-certificates/hlcacher.crt update=update-ca-certificates
  elif [[ -d /etc/pki/ca-trust/source/anchors ]] && have update-ca-trust; then        # Red Hat family
    target=/etc/pki/ca-trust/source/anchors/hlcacher.crt update=update-ca-trust
  elif [[ -d /etc/ca-certificates/trust-source/anchors ]] && have update-ca-trust; then   # Arch
    target=/etc/ca-certificates/trust-source/anchors/hlcacher.crt update=update-ca-trust
  else
    warn "CA not installed: no known trust store here (on Debian and Ubuntu, install ca-certificates first)"
    return
  fi
  fetch "$web/ca.crt" >"$pem"
  # One certificate and nothing else: whatever is in this file ends up trusted.
  [[ $(grep -c -- '-----BEGIN CERTIFICATE-----' "$pem") == 1 ]] || { warn "CA not installed: $web/ca.crt is not a single certificate"; return; }
  if [[ -f $target ]] && cmp -s "$pem" "$target"; then info "already trusted ($target)"; return; fi

  actual=$(sed '/-----/d' "$pem" | base64 -d | sha256sum | cut -d' ' -f1)
  info "CA SHA-256 fingerprint: $actual"
  [[ ! -f $target ]] || info "it replaces the different HLCacher CA in $target"
  if [[ -n $fingerprint ]]; then
    wanted=$(printf '%s' "$fingerprint" | tr '[:upper:]' '[:lower:]' | tr -cd '0-9a-f')
    [[ $wanted == "$actual" ]] || { warn "CA not installed: its fingerprint is not the one you gave"; return; }
  elif [[ $yes == 0 && $dry == 0 ]]; then
    info "It came over plain HTTP. Compare it with the Devices & TLS page, opened on a machine you trust."
    # The script itself may be on stdin (curl | bash), so ask on the terminal.
    if ! { read -r -p '   Trust it for every program on this machine? [y/N] ' answer </dev/tty; } 2>/dev/null; then
      warn "CA not installed: no terminal to ask on; use --yes or --ca-fingerprint"; return
    fi
    [[ $answer == [yY]* ]] || { warn "CA not installed: not confirmed"; return; }
  fi
  put "$target" <"$pem"
  [[ $dry == 1 ]] && return
  $update >/dev/null
  info "trusted; programs that are already running (Docker too) see it after a restart"
}
step "CA certificate"
if skipped ca; then info "skipped (--skip)"; else setup_ca; fi

# --- apt -------------------------------------------------------------------------------------------------------
setup_apt() {
  local ours=/etc/apt/apt.conf.d/99hlcacher file old
  if ! have apt-get; then info "skipped: not a Debian-family system"; return; fi
  old=$(apt-config dump | sed -nE 's/^Acquire::https?::Proxy "(.+)";$/\1/p' | sort -u | tr '\n' ' ' | hide_passwords)
  [[ -z $old ]] || info "current apt proxy: $old"
  # Comment out earlier proxies. Per-host lines (Acquire::http::Proxy::some.host "DIRECT") stay.
  for file in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [[ -f $file && $file != "$ours" ]] || continue
    grep -Eiq '^[[:space:]]*Acquire::https?::Proxy(-Auto-Detect)?[[:space:]]' "$file" || continue
    sed -E 's#^([[:space:]]*Acquire::https?::Proxy(-Auto-Detect)?[[:space:]].*)#// replaced by 99hlcacher: \1#I' "$file" | put "$file"
  done
  put "$ours" <<APT
// Written by HLCacher's setup-linux.sh. https:// sources are tunnelled, and cached only if HLCacher decrypts them.
Acquire::http::Proxy "$proxy";
Acquire::https::Proxy "$proxy";
APT
  if grep -rEqs '^[^#]*://[^/ ]+:3142/' /etc/apt/sources.list /etc/apt/sources.list.d; then
    warn "some apt sources name an apt-cacher-ng server (port 3142) in their URL; change those to the real mirror by hand"
  fi
  [[ $dry == 1 ]] && return
  local HTTP='' HTTPS='' AUTO='' AUTOS=''
  eval "$(apt-config shell HTTP Acquire::http::Proxy HTTPS Acquire::https::Proxy \
    AUTO Acquire::http::Proxy-Auto-Detect AUTOS Acquire::https::Proxy-Auto-Detect)"
  if [[ $HTTP != "$proxy" || $HTTPS != "$proxy" || -n $AUTO$AUTOS ]]; then
    warn "apt does NOT use HLCacher yet: a setting this script can't edit overrides it, in one of:"
    grep -rilE 'proxy' /etc/apt/apt.conf /etc/apt/apt.conf.d 2>/dev/null | grep -vF "$ours" | sed 's/^/     /' >&2 || true
  else
    info "apt now uses HLCacher; try: apt-get update"
  fi
}
step "apt"
if skipped apt; then info "skipped (--skip)"; else setup_apt; fi

# --- proxy variables -------------------------------------------------------------------------------------------
# Points existing http(s)_proxy values in FILE at HLCacher and keeps HLCacher itself out of the proxy.
proxy_vars='(https?|HTTPS?)_(proxy|PROXY)=["'\'']?'
repoint() {
  local file=$1
  grep -Eq "^[^#]*${proxy_vars}[^\"'[:space:]]" "$file" || return 1
  sed -E -e "/^[[:space:]]*#/!s#($proxy_vars)[^\"'[:space:]]+#\\1$proxy#g" \
    -e "/^[[:space:]]*#/!{/$host/!s#((no_proxy|NO_PROXY)=[\"']?)#\\1$host,#g}" "$file" | put "$file"
  grep -Eq '^[^#]*(no_proxy|NO_PROXY)=' "$file" ||
    warn "$file sets a proxy but no no_proxy; add at least localhost,127.0.0.1,::1,$host"
}
setup_env() {
  local file found=0
  for file in /etc/environment /etc/profile.d/*.sh; do
    [[ -f $file ]] || continue
    if repoint "$file"; then found=1; fi
  done
  if [[ $found == 1 ]]; then info "new logins use it"; else info "no proxy variables set, none added"; fi
}
step "Proxy variables"
if skipped env; then info "skipped (--skip)"; else setup_env; fi

# --- Docker ----------------------------------------------------------------------------------------------------
# Prints FILE's JSON with HLCacher added; unchanged input is printed as it was.
daemon_json() {
  python3 - "$@" <<'PY'
import copy, json, sys
path, mirror, registry, host, proxy, replace = sys.argv[1:7]
drop = set(sys.argv[7:])
try:
    text = open(path, encoding="utf-8").read()
except FileNotFoundError:
    text = ""
old = json.loads(text) if text.strip() else {}
new = copy.deepcopy(old)
keep = [m for m in old.get("registry-mirrors") or [] if m.rstrip("/") != mirror]
new["registry-mirrors"] = [mirror] + [m for m in keep if replace == "0" and m not in drop]
insecure = new.setdefault("insecure-registries", [])
if registry not in insecure:
    insecure.append(registry)
proxies = new.get("proxies") or {}
used = [k for k in ("http-proxy", "https-proxy") if proxies.get(k)]
for k in used:
    proxies[k] = proxy
if used and host not in proxies.get("no-proxy", "").split(","):
    proxies["no-proxy"] = ",".join(filter(None, [host, proxies.get("no-proxy", "")]))
sys.stdout.write(text if new == old else json.dumps(new, indent=2) + "\n")
PY
}
setup_docker() {
  local file=/etc/docker/daemon.json restart=0 mirrors='' m drop=() dropin before after
  if ! have dockerd; then
    if have snap && snap list docker >/dev/null 2>&1; then
      warn "Docker from snap is not handled; add the mirror to its daemon.json by hand (docs/DOCKER.md)"
    else info "skipped: no Docker engine here"; fi
    return
  fi
  if ! have python3; then
    warn "Docker not changed: python3 is needed to edit $file safely. By hand: docs/DOCKER.md"; return
  fi
  if [[ -s $file ]]; then
    mirrors=$(python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1])).get("registry-mirrors") or []))' "$file" 2>/dev/null) ||
      { warn "Docker not changed: $file is not valid JSON"; return; }
  fi
  # A mirror that turns out to be another HLCacher is the previous server: replace it. Others stay as fallbacks.
  while IFS= read -r m; do
    [[ -n $m && ${m%/} != "$web" ]] || continue
    if [[ $replace_mirrors == 1 ]]; then info "removing mirror $m (--replace-mirrors)"
    elif is_hlcacher "$m"; then info "replacing the previous HLCacher, $m"; drop+=("$m")
    else info "keeping mirror $m as a fallback (--replace-mirrors drops it)"; fi
  done <<<"$mirrors"

  daemon_json "$file" "$web" "$server" "$host" "$proxy" "$replace_mirrors" ${drop[@]+"${drop[@]}"} >"$work/daemon.json"
  if ! dockerd --validate --config-file "$work/daemon.json" >"$work/validate" 2>&1 && ! grep -q 'unknown flag' "$work/validate"; then
    warn "Docker not changed: dockerd rejects the new configuration: $(tail -n 1 "$work/validate")"; return
  fi
  # Proxy settings are read only when the daemon starts; mirrors are picked up by a reload.
  before=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("proxies"))' "$file" 2>/dev/null || echo None)
  after=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("proxies"))' "$work/daemon.json")
  [[ $before == "$after" ]] || restart=1
  put "$file" <"$work/daemon.json"
  for dropin in /etc/systemd/system/docker.service.d/*.conf /etc/default/docker; do
    [[ -f $dropin ]] || continue
    if repoint "$dropin" && [[ $changed == 1 ]]; then restart=1; fi
  done
  [[ $dry == 1 ]] && return

  if ! docker info >/dev/null 2>&1; then info "Docker is not running; it uses this when it starts"; return; fi
  if have systemctl && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    if [[ $restart == 1 && $restart_docker == 1 ]]; then systemctl restart docker
    else systemctl reload docker || warn "Docker did not reload; see: journalctl -u docker"; fi
  else
    pkill -HUP -x dockerd || warn "could not tell dockerd to reload"
  fi
  if [[ $restart == 1 && $restart_docker == 0 ]]; then
    warn "Docker's own proxy setting changed too; that part needs: systemctl restart docker (can stop containers)"
  fi
  sleep 1
  if [[ $(docker info --format '{{json .RegistryConfig.Mirrors}}') == *"$web"* ]]; then
    info "Docker Hub pulls now go through HLCacher"
  else
    warn "Docker does not list the mirror yet; see: journalctl -u docker"
  fi
}
step "Docker"
if skipped docker; then info "skipped (--skip)"; else setup_docker; fi

step "Done"
[[ ! -d $backup_dir ]] || info "previous files are in $backup_dir"
[[ $warnings == 0 ]] || info "$warnings thing(s) need a look, marked ! above"
info "check $web/devices.html and the dashboard's recent requests after the next download"
