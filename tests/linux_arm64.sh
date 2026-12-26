#!/usr/bin/env bash
# Run from the repository root. The Docker engine must already be running.
set -euo pipefail
umask 077
if [[ $# -lt 2 || $# -gt 3 || ! -f Cargo.lock || ! -f tests/trusted.py ]]; then
  echo "Usage: bash tests/linux_arm64.sh /path/to/mosdns-linux-arm64.zip LOCAL_RUST_IMAGE [AdGuardHome_linux_arm64.tar.gz]" >&2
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
python3 -B - "$1" "$stage" "${3:-}" <<'PY'
import hashlib, io, sys, tarfile, zipfile
from pathlib import Path

with Path(sys.argv[1]).open("rb") as f:
    data = f.read(8 * 1024 * 1024)
if hashlib.sha256(data).hexdigest() != "82d80a1a21606fca0bc6b65ac6f90d30cff6bb4a19a6ab6a246cf247dbb78bc0":
    sys.exit("Expected the official MosDNS v5.3.4 Linux arm64 ZIP")
with zipfile.ZipFile(io.BytesIO(data)) as archive:
    (Path(sys.argv[2]) / "mosdns").write_bytes(archive.read("mosdns"))
if sys.argv[3]:
    with Path(sys.argv[3]).open("rb") as f:
        data = f.read(16 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != "87ccc0d235f4d6b1746ca173d4df9e6badda0a03ff91c499c4bf6d2df78cee45":
        sys.exit("Expected the official AdGuard Home v1.0.3 Linux arm64 archive")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.getmember("./AdGuardHome/AdGuardHome")
        if not member.isfile():
            sys.exit("Invalid AdGuard Home executable")
        (Path(sys.argv[2]) / "AdGuardHome").write_bytes(archive.extractfile(member).read())
PY
artifacts=(vendor mosdns)
if [[ -n "${3:-}" ]]; then artifacts+=(AdGuardHome); fi
export TMPDIR="$stage" CARGO_NET_OFFLINE=true
cargo vendor --locked --offline --quiet "$stage/vendor" >/dev/null

# Stream an allowlist into tmpfs. No source directory, Docker socket or
# host trust store is mounted. All child processes share an isolated loopback.
COPYFILE_DISABLE=1 tar --no-xattrs -cf - Cargo.toml Cargo.lock src/*.rs \
  examples/*.json examples/*.txt web/server.py tests/*.py tests/cli.rs -C "$stage" "${artifacts[@]}" |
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
    if [ -f AdGuardHome ]; then
        echo "4c1dc3218e64f3a7436d17d15645f6617198a03cd911ccb6bdcaf43765afa001  AdGuardHome" | sha256sum -c -
        chmod 700 AdGuardHome
        ./AdGuardHome --version
        python3 -B tests/agh.py --core "$PWD/mosdns" --agh "$PWD/AdGuardHome" --openssl /usr/bin/openssl
    fi
    python3 -B tests/trusted.py --expiry --core "$PWD/mosdns" --openssl /usr/bin/openssl
  '
