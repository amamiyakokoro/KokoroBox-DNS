#!/usr/bin/env bash
# Opt-in release runner only. Use the verified package only. No extra upstream downloads.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${TEST_UPSTREAMS:-} == true && $# == 1 ]] || exit 2
umask 077
candidate=$1
(cd "$candidate" && sha256sum --check --strict SHA256SUMS)
cmp packaging/cores.lock.json "$candidate/cores.lock.json"
cmp packaging/systemd/kokorobox-dns@.service "$candidate/kokorobox-dns@.service"
# The runner streams only synthetic fixtures and the three verified executables into tmpfs.
image=docker.io/library/python@sha256:b22e52bebdec5808415a214c52d9d46018095cdd48f998fb547ff481e5c8bbba
tar -cf - examples/*.json examples/filters.txt tests/*.py web/server.py packaging/systemd/kokorobox-dns@.service \
  -C "$candidate" kokorobox-dns cores/mosdns cores/AdGuardHome |
  docker run --rm -i --platform linux/amd64 --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --pids-limit 128 \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m,mode=1777 -w /tmp -e HOME=/tmp \
    --entrypoint /bin/sh "$image" -ec '
      umask 077
      mkdir probe
      cd probe
      tar xf -
      chmod 700 cores/mosdns cores/AdGuardHome kokorobox-dns
      mkdir -p target/debug
      mv kokorobox-dns cores target/debug/
      core="$PWD/target/debug/cores/mosdns"
      agh="$PWD/target/debug/cores/AdGuardHome"
      "$core" version
      "$agh" --version
      python3 -B tests/service.py --core "$core"
      python3 -B tests/cache_load.py --core "$core" --agh "$agh" --openssl /usr/bin/openssl --restart-rounds 3
      python3 -B tests/advanced.py --core "$core"
      python3 -B tests/trusted.py --expiry --core "$core" --openssl /usr/bin/openssl
      python3 -B tests/persistence.py --core "$core" --openssl /usr/bin/openssl
      python3 -B tests/agh.py --core "$core" --bundled-agh --openssl /usr/bin/openssl
    '
