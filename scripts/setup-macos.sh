#!/bin/bash
# Points this Mac at an HLCacher server: system proxy (PAC file), Docker Desktop or OrbStack, and the HLCacher CA.
# It looks at what the Mac has, changes only that, and is safe to run again (also to move to a new server).
# Written for the bash 3.2 that macOS ships; no Homebrew or Xcode tools needed.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: ./setup-macos.sh --server HOST[:WEBPORT] [options]      (not with sudo; it asks when it needs to)

  --server HOST[:PORT]    HLCacher's address; PORT is the dashboard port (default 8080)
  --dry-run               show what would change, change nothing
  --yes                   trust the CA without asking
  --ca-fingerprint HEX    trust the CA only if its SHA-256 fingerprint is this one
  --skip LIST             leave parts alone: proxy,docker,ca (comma separated)
  --replace-mirrors       drop every other Docker registry mirror instead of keeping them as fallbacks

What it does:
  proxy   sets the PAC file on every network service and turns off an earlier manual web proxy
  docker  uses HLCacher as Docker Hub mirror in Docker Desktop and OrbStack
  ca      downloads and trusts the HLCacher CA, if the server has TLS interception on
Previous settings are saved in ~/.hlcacher-backup/ first.
USAGE
}

server='' dry=0 yes=0 fingerprint='' skip=',' replace_mirrors=0
need() { [[ $# -ge 2 && -n $2 ]] || { echo "$1 needs a value" >&2; exit 2; }; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --server) need "$@"; server=$2; shift ;;
    --ca-fingerprint) need "$@"; fingerprint=$2; shift ;;
    --skip) need "$@"; skip=",$2,"; shift ;;
    --dry-run) dry=1 ;;
    --yes) yes=1 ;;
    --replace-mirrors) replace_mirrors=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

warnings=0
step() { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
warn() { printf ' ! %s\n' "$*" >&2; warnings=$((warnings + 1)); }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
skipped() { [[ $skip == *",$1,"* ]]; }

[[ $(uname -s) == Darwin ]] || die "this script is for macOS"
[[ -n $server ]] || { usage >&2; exit 2; }
[[ $EUID != 0 ]] || die "run this as yourself, not with sudo: Docker's settings are in your home folder"
server=${server#http://}; server=${server%/}
[[ $server =~ ^[A-Za-z0-9._-]+(:[0-9]+)?$ ]] || die "--server must be a host name or IPv4 address, with an optional port: $server"
[[ $server == *:* ]] || server=$server:8080
web=http://$server
pac=$web/proxy.pac

# Straight to the server: an old proxy setting must not get in the way.
fetch() { curl -fsS --noproxy '*' --max-time 10 "$1"; }
is_hlcacher() { [[ $(fetch "${1%/}/healthz" 2>/dev/null) == *'"storage"'* ]]; }

backup_dir=$HOME/.hlcacher-backup/$(date +%Y%m%d-%H%M%S)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
make_backup_dir() { mkdir -p "$backup_dir"; chmod 700 "$HOME/.hlcacher-backup" "$backup_dir"; }

step "HLCacher at $web"
is_hlcacher "$web" || die "no healthy HLCacher answers at $web/healthz; nothing was changed"
[[ $(fetch "$pac") == *FindProxyForURL* ]] || die "$pac is not a PAC file; nothing was changed"
info "found it"
[[ $dry == 0 ]] || info "dry run: nothing will be changed"

# --- CA --------------------------------------------------------------------------------------------------------
setup_ca() {
  local pem=$work/ca.crt keychain=/Library/Keychains/System.keychain actual wanted answer known
  if [[ $(fetch "$web/api/tls") != *'"enabled":true'* ]]; then
    info "skipped: the server has TLS interception off, so it has no CA (HLCacher__Tls__Enabled)"
    return
  fi
  fetch "$web/ca.crt" >"$pem"
  [[ $(grep -c -- '-----BEGIN CERTIFICATE-----' "$pem") == 1 ]] || { warn "CA not installed: $web/ca.crt is not a single certificate"; return; }
  actual=$(sed '/-----/d' "$pem" | base64 -D | shasum -a 256 | cut -d' ' -f1)
  known=$(security find-certificate -a -c 'HLCacher CA' -Z "$keychain" 2>/dev/null | sed -n 's/^SHA-256 hash: //p' | tr '[:upper:]' '[:lower:]')
  if [[ $known == *"$actual"* ]] && security verify-cert -c "$pem" >/dev/null 2>&1; then
    info "already trusted"; return
  fi
  info "CA SHA-256 fingerprint: $actual"
  if [[ -n $fingerprint ]]; then
    wanted=$(printf '%s' "$fingerprint" | tr '[:upper:]' '[:lower:]' | tr -cd '0-9a-f')
    [[ $wanted == "$actual" ]] || { warn "CA not installed: its fingerprint is not the one you gave"; return; }
  elif [[ $yes == 0 && $dry == 0 ]]; then
    info "It came over plain HTTP. Compare it with the Devices & TLS page, opened on a machine you trust."
    # The script itself may be on stdin (curl | bash), so ask on the terminal.
    if ! { read -r -p '   Trust it for every user of this Mac? [y/N] ' answer </dev/tty; } 2>/dev/null; then
      warn "CA not installed: no terminal to ask on; use --yes or --ca-fingerprint"; return
    fi
    [[ $answer == [yY]* ]] || { warn "CA not installed: not confirmed"; return; }
  fi
  if [[ $dry == 1 ]]; then info "would add it to the System keychain as a trusted root"; return; fi
  sudo security add-trusted-cert -d -r trustRoot -k "$keychain" "$pem" || { warn "CA not installed: macOS refused it"; return; }
  info "trusted"
  while IFS= read -r wanted; do
    [[ -z $wanted || $wanted == "$actual" ]] ||
      info "an older HLCacher CA is still trusted; remove it with: sudo security delete-certificate -Z $wanted -t $keychain"
  done <<<"$known"
}
step "CA certificate"
if skipped ca; then info "skipped (--skip)"; else setup_ca; fi

# --- System proxy ----------------------------------------------------------------------------------------------
setup_proxy() {
  local service current kind saved=0
  while IFS= read -r service; do
    [[ -n $service && $service != \** ]] || continue   # a leading * marks a disabled service
    current=$(networksetup -getautoproxyurl "$service" 2>/dev/null) || continue
    local manual=''
    for kind in webproxy securewebproxy; do
      # "Enabled: Yes" is the first line here; "Authenticated Proxy Enabled: 0" further down is something else.
      if [[ $(networksetup "-get$kind" "$service") == 'Enabled: Yes'* ]]; then manual="$manual $kind"; fi
    done
    if [[ -z $manual && $current == "URL: $pac"$'\n''Enabled: Yes'* ]]; then info "$service: already set"; continue; fi
    if [[ $current == *'Enabled: Yes'* ]]; then info "$service: was using $(printf '%s\n' "$current" | sed -n 's/^URL: //p')"; fi
    [[ -z $manual ]] || info "$service: a manual proxy is on ($(networksetup -getwebproxy "$service" | sed -n 's/^Server: //p')); turning it off"
    if [[ $dry == 1 ]]; then info "$service: would use $pac"; continue; fi
    if [[ $saved == 0 ]]; then make_backup_dir; saved=1; fi
    { echo "[$service]"; printf '%s\n' "$current"; echo "-- web"; networksetup -getwebproxy "$service"
      echo "-- secure web"; networksetup -getsecurewebproxy "$service"; echo; } >>"$backup_dir/network-proxies.txt"
    for kind in $manual; do sudo networksetup "-set${kind}state" "$service" off; done
    if sudo networksetup -setautoproxyurl "$service" "$pac" && sudo networksetup -setautoproxystate "$service" on; then
      info "$service: now uses $pac"
    else warn "$service: macOS did not take the proxy setting"; fi
  done < <(networksetup -listallnetworkservices | tail -n +2)
  if grep -Eqs '^[^#]*(http|https|HTTP|HTTPS)_(proxy|PROXY)=' ~/.zshrc ~/.zprofile ~/.zshenv ~/.bash_profile ~/.bashrc; then
    warn "your shell start-up files set http(s)_proxy; the PAC file does not change those, so check they are still right"
  fi
}
step "System proxy"
if skipped proxy; then info "skipped (--skip)"; else setup_proxy; fi

# --- Docker ----------------------------------------------------------------------------------------------------
# JSON through JavaScript for Automation: it is part of macOS, python3 and jq are not.
cat >"$work/daemon.js" <<'JS'
function run(argv) {
  ObjC.import("Foundation");
  const [action, path, mirror, registry, replace, ...drop] = argv;
  const raw = $.NSString.stringWithContentsOfFileEncodingError(path, $.NSUTF8StringEncoding, null);
  const text = raw.isNil() ? "" : raw.js;
  const config = text.trim() ? JSON.parse(text) : {};
  const mirrors = config["registry-mirrors"] || [];
  if (action === "mirrors") return mirrors.join("\n");
  const before = JSON.stringify(config);
  const same = m => m.replace(/\/$/, "") === mirror;
  config["registry-mirrors"] = [mirror].concat(mirrors.filter(m => !same(m) && replace === "0" && !drop.includes(m)));
  const insecure = config["insecure-registries"] || [];
  config["insecure-registries"] = insecure.includes(registry) ? insecure : insecure.concat(registry);
  return JSON.stringify(config) === before ? text.replace(/\n$/, "") : JSON.stringify(config, null, 2);
}
JS
daemon_js() { osascript -l JavaScript "$work/daemon.js" "$@"; }

# docker_config LABEL FILE HOW-TO-RESTART
docker_config() {
  local label=$1 file=$2 restart=$3 mirrors m drop=()
  if ! mirrors=$(daemon_js mirrors "$file" 2>/dev/null); then warn "$label not changed: $file is not valid JSON"; return; fi
  while IFS= read -r m; do
    [[ -n $m && ${m%/} != "$web" ]] || continue
    if [[ $replace_mirrors == 1 ]]; then info "removing mirror $m (--replace-mirrors)"
    elif is_hlcacher "$m"; then info "replacing the previous HLCacher, $m"; drop+=("$m")
    else info "keeping mirror $m as a fallback (--replace-mirrors drops it)"; fi
  done <<<"$mirrors"
  daemon_js edit "$file" "$web" "$server" "$replace_mirrors" ${drop[@]+"${drop[@]}"} >"$work/daemon.json"
  if [[ -f $file ]] && diff -q "$work/daemon.json" "$file" >/dev/null; then info "$label: already set"; return; fi
  if [[ $dry == 1 ]]; then
    info "$label: would write $file:"
    { diff -u "$([[ -f $file ]] && echo "$file" || echo /dev/null)" "$work/daemon.json" || true; } | tail -n +3 | sed 's/^/     /'
    return
  fi
  if [[ -f $file ]]; then make_backup_dir; cp -p "$file" "$backup_dir/$(echo "$label" | tr ' ' '-')-$(basename "$file")"; fi
  mkdir -p "$(dirname "$file")"
  cat "$work/daemon.json" >"$file"
  info "$label: wrote $file"
  info "$label: restart it to use the mirror ($restart); that stops running containers"
}
setup_docker() {
  local found=0
  if [[ -d /Applications/Docker.app || -f $HOME/.docker/daemon.json ]]; then
    found=1; docker_config "Docker Desktop" "$HOME/.docker/daemon.json" "whale menu > Restart"
  fi
  if [[ -d /Applications/OrbStack.app || -d $HOME/.orbstack ]]; then
    found=1; docker_config "OrbStack" "$HOME/.orbstack/config/docker.json" "orb restart docker"
  fi
  if [[ -d $HOME/.colima ]]; then
    found=1; warn "Colima is not handled; add the mirror under docker: in ~/.colima/default/colima.yaml (docs/DOCKER.md)"
  fi
  [[ $found == 1 ]] || info "skipped: no Docker Desktop or OrbStack here"
}
step "Docker"
if skipped docker; then info "skipped (--skip)"; else setup_docker; fi

step "Done"
[[ ! -d $backup_dir ]] || info "previous settings are in $backup_dir"
[[ $warnings == 0 ]] || info "$warnings thing(s) need a look, marked ! above"
info "check $web and its recent requests after the next download"
