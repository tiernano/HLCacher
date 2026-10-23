#!/usr/bin/env bash
# Starts a throwaway single-node Garage on :3900 with a bucket and key, and prints the
# HLCACHER_TEST_S3_* variables that make S3BlobStoreTests run against it:
#   eval "$(tests/garage/run-garage.sh)" && dotnet test
set -euo pipefail

image=dxflrs/garage:v2.1.0
here=$(cd "$(dirname "$0")" && pwd)

docker rm -f hlcacher-garage >/dev/null 2>&1 || true
docker run -d --name hlcacher-garage -p 3900:3900 -p 3901:3901 \
  -v "$here/garage.toml:/etc/garage.toml:ro" "$image" >/dev/null

garage() { docker exec hlcacher-garage /garage "$@" 2>/dev/null; }
for _ in $(seq 30); do garage status >/dev/null 2>&1 && break; sleep 1; done

node=$(garage node id -q | cut -d@ -f1)
garage layout assign -z dc1 -c 1G "$node" >/dev/null
garage layout apply --version 1 >/dev/null
garage bucket create hlcacher-test >/dev/null
key=$(garage key create hlcacher-test)
garage bucket allow --read --write --owner hlcacher-test --key hlcacher-test >/dev/null

echo "export HLCACHER_TEST_S3_ENDPOINT=http://127.0.0.1:3900"
echo "export HLCACHER_TEST_S3_BUCKET=hlcacher-test"
echo "export HLCACHER_TEST_S3_REGION=garage"
echo "export HLCACHER_TEST_S3_ACCESS_KEY=$(awk '/Key ID:/ {print $3}' <<<"$key")"
echo "export HLCACHER_TEST_S3_SECRET_KEY=$(awk '/Secret key:/ {print $3}' <<<"$key")"
