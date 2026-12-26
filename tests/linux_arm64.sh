#!/usr/bin/env bash
# Run from the repository root. The Docker engine must already be running.
set -euo pipefail
umask 077
if [[ $# != 2 || ! -f Cargo.lock || ! -f tests/trusted.py ]]; then
  echo "Usage: bash tests/linux_arm64.sh /path/to/mosdns-linux-arm64.zip LOCAL_RUST_IMAGE" >&2
  exit 2
fi
unset DOCKER_CONTEXT
export DOCKER_HOST=${DOCKER_HOST:-unix:///var/run/docker.sock}
[[ "$DOCKER_HOST" == unix:///* ]] || { echo "Local Docker socket required" >&2; exit 2; }
image=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$2")
[[ "$image" == "linux/arm64 sha256:"* ]] || { echo "Expected local linux/arm64 image" >&2; exit 2; }

mkdir -p target
stage=$(mktemp -d "$PWD/target/p0-linux.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
# Verify the exact release bytes before extraction. Don't unpack other entries.
python3 -B - "$1" "$stage" <<'PY'
import hashlib, io, sys, zipfile
from pathlib import Path

with Path(sys.argv[1]).open("rb") as f:
    data = f.read(8 * 1024 * 1024)
if hashlib.sha256(data).hexdigest() != "82d80a1a21606fca0bc6b65ac6f90d30cff6bb4a19a6ab6a246cf247dbb78bc0":
    sys.exit("Expected the official MosDNS v5.3.4 Linux arm64 ZIP")
with zipfile.ZipFile(io.BytesIO(data)) as archive:
    (Path(sys.argv[2]) / "mosdns").write_bytes(archive.read("mosdns"))
PY
export TMPDIR="$stage" CARGO_NET_OFFLINE=true
cargo vendor --locked --offline --quiet "$stage/vendor" >/dev/null

# Stream an allowlist into tmpfs. No source directory, Docker socket or
# host trust store is mounted. All child processes share an isolated loopback.
COPYFILE_DISABLE=1 tar --no-xattrs -cf - Cargo.toml Cargo.lock src/*.rs \
  examples/*.json examples/*.txt web/server.py tests/*.py -C "$stage" vendor mosdns |
  docker run -i --rm --pull=never --network=none --read-only --user=65534:65534 \
  --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=128 --memory=1536m \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=768m,mode=1777 --workdir=/tmp --env HOME=/tmp \
  --entrypoint=/bin/sh "${image#* }" -ec '
    umask 077
    mkdir /tmp/dns
    cd /tmp/dns
    tar xf -
    echo "5e651992dbec784df43e0e483428319b0f2892f5fadfd4e39a1462a5d62cb495  mosdns" | sha256sum -c -
    chmod 700 mosdns
    ./mosdns version
    export CARGO_HOME=/tmp/cargo CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0
    mkdir .cargo
    printf "%s\n" "[source.crates-io]" "replace-with = \"offline\"" \
      "[source.offline]" "directory = \"vendor\"" > .cargo/config.toml
    cargo build --locked --offline -q
    cargo test --locked --offline -q
    python3 -B tests/fixture_controls.py --openssl /usr/bin/openssl
    python3 -B tests/trusted.py --expiry --core "$PWD/mosdns" --openssl /usr/bin/openssl
  '
