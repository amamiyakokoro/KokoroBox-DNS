#!/usr/bin/env bash
# Run from the repository root. The Docker engine must already be running.
set -euo pipefail
umask 077
if [[ $# -lt 2 || $# -gt 3 || -z "$1" || -z "$2" || ( $# -eq 3 && -z "${3:-}" ) || ! -f Cargo.lock || ! -f tests/trusted.py ]]; then
  echo "Usage: bash tests/linux_arm64.sh ZIP|--cached LOCAL_RUST_IMAGE|--verify-only [AGH_TGZ|--cached]" >&2
  exit 2
fi
# Explicit --cached never downloads or silently skips a requested fixture.
mosdns=$1
agh=${3:-}
if [[ $mosdns == --cached ]]; then mosdns=target/verified-releases/v5.3.4-mosdns-linux-arm64.zip; fi
if [[ $agh == --cached ]]; then agh=target/verified-releases/v1.0.3-AdGuardHome_linux_arm64.tar.gz; fi
for file in "$mosdns" "$agh"; do
  if [[ -n "$file" && ( ! -f "$file" || -L "$file" ) ]]; then
    echo "Expected a regular local release archive (no symlinks)" >&2
    exit 2
  fi
done
mkdir -p target
stage=$(mktemp -d "$PWD/target/p0-linux.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
# The release and the isolated harness share one lock. No downloads.
verifier="$(cd "$(dirname "$0")/../packaging" && pwd)/verify_cores.py"
python3 -B "$verifier" mosdns linux-arm64 "$mosdns" --stage "$stage/mosdns"
if [[ -n "$agh" ]]; then
  python3 -B "$verifier" adguardhome linux-arm64 "$agh" --stage "$stage/AdGuardHome"
fi
if [[ $2 == --verify-only ]]; then exit 0; fi
unset DOCKER_CONTEXT
export DOCKER_HOST=${DOCKER_HOST:-unix:///var/run/docker.sock}
[[ "$DOCKER_HOST" == unix:///* ]] || { echo "Local Docker socket required" >&2; exit 2; }
image=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$2")
[[ "$image" == "linux/arm64 sha256:"* ]] || { echo "Expected local linux/arm64 image" >&2; exit 2; }

artifacts=(vendor mosdns cores.sha256)
if [[ -n "$agh" ]]; then artifacts+=(AdGuardHome); fi
(cd "$stage" && python3 -B - <<'PY' >cores.sha256
import hashlib
from pathlib import Path
for name in ("mosdns", "AdGuardHome"):
    if Path(name).is_file():
        print(hashlib.sha256(Path(name).read_bytes()).hexdigest(), " " + name)
PY
)
export TMPDIR="$stage" CARGO_NET_OFFLINE=true
cargo vendor --locked --offline --quiet "$stage/vendor" >/dev/null

# Stream an allowlist into tmpfs. No source directory, Docker socket or
# host trust store is mounted. All child processes share an isolated loopback.
COPYFILE_DISABLE=1 tar --no-xattrs -cf - Cargo.toml Cargo.lock src/*.rs src/persistence/*.rs \
  examples/*.json examples/*.txt packaging/rocky-smoke.json packaging/cores.lock.json web/server.py web/*.js web/*.css web/*.html web/icon.png tools/query_metrics.py packaging/systemd/kokorobox-dns@.service \
  tests/*.py tests/cli.rs -C "$stage" "${artifacts[@]}" |
  docker run -i --rm --pull=never --network=none --read-only --user=65534:65534 \
  --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=128 --memory=1536m \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=768m,mode=1777 --workdir=/tmp --env HOME=/tmp \
  --entrypoint=/bin/sh "${image#* }" -ec '
    umask 077
    mkdir /tmp/dns
    cd /tmp/dns
    tar xf -
    sha256sum -c cores.sha256
    chmod 700 mosdns
    ./mosdns version
    export CARGO_HOME=/tmp/cargo CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0
    mkdir .cargo
    printf "%s\n" "[source.crates-io]" "replace-with = \"offline\"" \
      "[source.offline]" "directory = \"vendor\"" > .cargo/config.toml
    cargo build --locked --offline -q
    cargo test --locked --offline -q
    python3 -B tests/readiness.py -q
    python3 -B tests/service.py --core "$PWD/mosdns"
    python3 -B tests/advanced.py --core "$PWD/mosdns"
    python3 -B tests/fixture_controls.py --openssl /usr/bin/openssl
    python3 -B tests/rollback.py --core "$PWD/mosdns" --openssl /usr/bin/openssl
    python3 -B tests/rollback.py --core "$PWD/mosdns" --openssl /usr/bin/openssl --trusted
    if [ -f AdGuardHome ]; then
        chmod 700 AdGuardHome
        ./AdGuardHome --version
        python3 -B tests/agh.py --core "$PWD/mosdns" --agh "$PWD/AdGuardHome" --openssl /usr/bin/openssl
    fi
    python3 -B tests/trusted.py --expiry --core "$PWD/mosdns" --openssl /usr/bin/openssl
    python3 -B tests/persistence.py --core "$PWD/mosdns" --openssl /usr/bin/openssl
  '
