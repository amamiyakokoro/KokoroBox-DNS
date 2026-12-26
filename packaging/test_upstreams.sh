#!/usr/bin/env bash
# Opt-in release runner only. Never place upstream binaries in dist or run them on the host.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${TEST_UPSTREAMS:-} == true && $# == 1 ]] || exit 2
umask 077
candidate=$1
(cd "$candidate" && sha256sum --check --strict SHA256SUMS)
cmp packaging/cores.lock.json "$candidate/cores.lock.json"
stage=$(mktemp -d "${RUNNER_TEMP:?}/core-check.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
for project in mosdns adguardhome; do
  url=$(cd packaging && python3 -B -c 'import sys, verify_cores
print(verify_cores.load()[sys.argv[1]]["assets"]["linux-amd64"]["url"])' "$project")
  curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-filesize 67108864 --max-time 180 --output "$stage/$project.archive" "$url"
  python3 -B packaging/verify_cores.py "$project" linux-amd64 "$stage/$project.archive" --stage "$stage/$project"
done

# The runner streams only synthetic fixtures and the three verified executables into tmpfs.
image=docker.io/library/python@sha256:b22e52bebdec5808415a214c52d9d46018095cdd48f998fb547ff481e5c8bbba
tar -cf - examples/*.json examples/filters.txt tests/*.py web/server.py packaging/systemd/kokorobox-dns@.service \
  -C "$stage" mosdns adguardhome -C "$candidate" kokorobox-dns |
  docker run --rm -i --platform linux/amd64 --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --pids-limit 128 \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m,mode=1777 -w /tmp -e HOME=/tmp \
    --entrypoint /bin/sh "$image" -ec '
      umask 077
      mkdir probe
      cd probe
      tar xf -
      chmod 700 mosdns adguardhome kokorobox-dns
      mkdir -p target/debug
      mv kokorobox-dns target/debug/
      ./mosdns version
      ./adguardhome --version
      python3 -B tests/service.py --core "$PWD/mosdns"
      python3 -B tests/cache_load.py --core "$PWD/mosdns" --agh "$PWD/adguardhome" --openssl /usr/bin/openssl --restart-rounds 3
      python3 -B tests/advanced.py --core "$PWD/mosdns"
      python3 -B tests/trusted.py --expiry --core "$PWD/mosdns" --openssl /usr/bin/openssl
      python3 -B tests/persistence.py --core "$PWD/mosdns" --openssl /usr/bin/openssl
      python3 -B tests/agh.py --core "$PWD/mosdns" --agh "$PWD/adguardhome" --openssl /usr/bin/openssl
    '
