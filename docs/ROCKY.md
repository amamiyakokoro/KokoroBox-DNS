# Rocky Linux 8.10 x86_64 preflight

This guide targets the 0.3.1 Linux x86_64 package. The published 0.2.0 archive requires an external MosDNS. For that release use its tagged guide. The new archive includes the static musl CLI with its console, MosDNS v5.3.4 and AdGuard Home v1.0.3. The two upstream programs keep separate processes. No Python, Rust or separate DNS core installation is needed at runtime. The test uses Bash, tar/gzip, coreutils, ss, dig and a private executable directory. Stop if a prerequisite is missing. Do not change SELinux, mounts, firewall or system settings to make this work.

## Verify before execution

For a **new candidate** use a reviewed checkout of the exact commit on a machine with Python 3.10+ and GNU readelf. Supply the version and full commit independently of the archive. The offline check reads the package in memory, checks the exact regular files, modes and upstream pins, recomputes both layers of checksums, compares resources and lock hashes with the checkout, and inspects a temporary non-executable copy of the CLI. It cannot authenticate the build or prove which static libc was used. CI also checks the build target and runs the unpacked program. Never use this development checkout to validate resources from an older release.

```sh
python3 -B packaging/release.py --verify "$ARCHIVE" --sha256 "$EXPECTED_SHA256" --version "$VERSION" --commit "$EXPECTED_COMMIT"
```

In a fresh private directory containing only the two approved release assets, compare the archive SHA-256 with the digest from the trusted build run for the reviewed commit. A matching checksum alone cannot authenticate the source. Review the archive listing before extracting. Use an unprivileged account.

```bash
set -eu
umask 077
test "$(uname -sm)" = "Linux x86_64"
test "$(id -u)" != 0
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
name=kokorobox-dns-$VERSION-linux-x86_64-musl
: "${EXPECTED_SHA256:?set the independently checked archive SHA-256}"
: "${EXPECTED_COMMIT:?set the reviewed full commit SHA}"
[[ "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ && "$EXPECTED_COMMIT" =~ ^[0-9a-f]{40}$ ]] || exit 1
printf '%s  %s\n' "$EXPECTED_SHA256" "$name.tar.gz" | sha256sum --check --strict -
[[ "$(cat SHA256SUMS)" == "$EXPECTED_SHA256  $name.tar.gz" ]] || exit 1
tar -tzf "$name.tar.gz"
```

Expect only the 15 files below under the versioned directory. Do not proceed on errors, unexpected files or links.

```bash
test ! -e "$name"
tar -xzf "$name.tar.gz" --no-same-owner
cd "$name"
sha256sum --check --strict SHA256SUMS
cat BUILDINFO
grep -Fx "commit=$EXPECTED_COMMIT" BUILDINFO
grep -Fx "tag=$VERSION" BUILDINFO
grep -Fx "target=x86_64-unknown-linux-musl" BUILDINFO
test "$(./kokorobox-dns --version)" = "kokorobox-dns $VERSION"
```

Files are `kokorobox-dns`, `BUILDINFO`, `LICENSE`, `cores.lock.json`, `verify_cores.py`, `rocky-smoke.json`, `ROCKY.md`, `kokorobox-dns@.service`, `SHA256SUMS`, `cores/mosdns`, `cores/AdGuardHome`, `licenses/{mosdns,adguardhome}.txt` and `sources/{mosdns,adguardhome}.tar.gz`. Only the CLI and two cores have execute bits. The matching source is the reviewed commit of [KokoroBox-DNS](https://github.com/amamiyakokoro/KokoroBox-DNS).

The lock records the bundled MosDNS and optional AdGuard Home versions, sources and archive hashes. On a trusted verification machine with Python 3.10+, use `python3 -B verify_cores.py mosdns linux-amd64 ARCHIVE --compare EXECUTABLE` with approved local files. The verifier does not fetch or run either file. Version output alone cannot establish provenance.

The service template expects the complete tree in `/opt/kokorobox-dns/`. It starts the backend alone. To use the optional AGH front end, review an existing configuration with a separate working directory, listener ports, access controls and a loopback upstream pointing to the policy port. Run `./kokorobox-dns agh /absolute/AdGuardHome.yaml /absolute/work --check-config` before launching in the foreground without the final flag. The launcher disables version checks. Filter updates and network exposure follow AGH's own configuration. Do not reuse a live instance's configuration or data directory.

## Isolated test after separate host approval

Leave the existing services on 53 and 2053 alone. Keep the full tree together under trusted ownership. The CLI checks the bundled binary against its compiled-in SHA-256. Group or world writable cores and core directories are rejected. Never use the running service's configuration or working directory. Check UDP and TCP on all interfaces. Any existing binding, ambiguous result or startup error means stop. Choose other unused high ports in a fresh **copy** of the policy if necessary and adjust the test commands. A free-port check cannot reserve a port.

```bash
ports=$(ss -H -aunt '( sport = :31553 or sport = :31554 or sport = :31555 )')
test -z "$ports"
mkdir -m 700 probe
cp rocky-smoke.json probe/policy.json
cd probe
../kokorobox-dns render policy.json mosdns.json
../kokorobox-dns check policy.json mosdns.json
../kokorobox-dns run policy.json mosdns.json
```

Keep this process in the foreground. The CLI supervises the separate MosDNS process and serves its own console on a random 127.0.0.1 TCP port. Read `policy.web/session.json` privately for the URL and token. Never copy the token into logs or URLs. Verify the console opens, then lock it. Avoid saving changes during this probe. If it exits, do not send queries. From a second terminal in that same `probe` directory, verify the new process owns both loopback listeners at 127.0.0.1:31553 using `ss -lnutp`. The unused DoH and DoT endpoints point at loopback ports 31554 and 31555. No real upstream or proxy should be running there. Query only the cases below.

```bash
../kokorobox-dns doctor policy.json --wait 8
for item in 'probe.home.arpa A' 'probe.home.arpa AAAA' '17.2.0.192.in-addr.arpa PTR' 'ads.example A' 'missing.home.arpa A'
do
  read -r owner type <<< "$item"
  ../kokorobox-dns explain policy.json "$owner" "$type"
  for transport in +notcp +tcp
  do
    dig -r @127.0.0.1 -p 31553 "$owner." "$type" "$transport" +ignore +nosearch +tries=1 +time=2 +noall +comments +answer
  done
done
```

Compare the offline prediction with **both** replies. Expect A `192.0.2.17`, AAAA `2001:db8::17`, PTR `probe.home.arpa.`, then NXDOMAIN and REFUSED respectively. Check for truncation, errors or timeouts. This tests local policy only. It does not test the existing services, production routing, upstream TLS, proxy behavior or cache lifetime.

Stop only the test foreground process with Ctrl-C. Confirm the two DNS listeners and the management listener are gone with `ss -lnutp`. Confirm `policy.web/session.json` disappeared. Inspect the private directory, remove only the two generated files `probe/policy.json` and `probe/mosdns.json` and remove `probe/policy.web` and `probe` only when empty. Keep the core, original policies and existing services untouched.

## Named upstream groups

An isolated GNU build with MosDNS v5.3.4 used three controlled DoH endpoints and a DoT endpoint behind a loopback SOCKS5 relay. Ordered rules, two concurrent queries, a third batch after successive failures, NXDOMAIN and NODATA, DDNS bypass and repeated UDP/TCP hits passed. A 250 ms threshold yielded a secondary answer at 251 ms in one run. No direct query was observed at the controlled endpoints after the relay stopped. These timings are synthetic and exclude production traffic.

## Migration gates

The 0.2.0 policy format adds optional parallel TLS endpoints, ordered rules, a gray default and reverse-zone NXDOMAIN responses. Release 0.1.1 cannot load those features. Test the exact 0.3.1 musl archive in isolation before any change. The Rocky development check used a locally linked GNU executable with a separate, verified MosDNS v5.3.4 process.

1. Inventory direct users of the backend port, including non-loopback clients. The candidate binds only to loopback. Keep AdGuard Home responsible for filtering, rewrites, client policy, private reverse lookups and reporting during a backend migration.
2. Preserve rule order. Review exceptions ahead of broader routes and compare exact, keyword and suffix matches. Record all skipped expressions. In an isolated test the installed core did not match bare names against entries carrying a trailing `:@` annotation. Stripping it can widen policy. A sample missing all regex hits does not establish complete coverage.
3. Check the privacy impact of sending unclassified address queries to local resolvers. Compare mixed IP responses, failures and delay against the existing timed fallback. Verify both proxy destinations and actual egress. A successful race between two encrypted endpoints provides no independent validation.
4. Use a private independent listener. Compare UDP and TCP with both existing entry points. Separate response code, owner, record type, content, TTL and observed path. Investigate rotating answers with independent cold and warm trials. Check cache sizing and restart behavior. The candidate uses per-route memory caches by default. Test optional restart snapshots separately with a private cache directory.
5. Rehearse with a separate test front end before changing any production upstream. Verify behavior during backend and proxy outages, recovery, latency under load, permissions, readiness and rollback to the prior policy and executable. Keep the original service available and require separate cutover approval. Replacing AdGuard Home requires its own acceptance tests for filtering, client behavior, reverse lookup, logging and statistics.

## Observe existing backend clients

With existing read access to Linux connection tracking and the `ip` utility, run the following on the target host. The observer only reads the current network namespace and never sends queries.

```sh
python3 -B tools/port_observer.py --port 2053 --seconds 180 --interval 3
```

The report contains the peak number of entries per category and distinct source address counts per transport across samples. It checks the reply tuple for translated destinations, excludes forwarded traffic to other hosts and separates loopback, same-host and external sources. Source addresses stay in memory during the run. No raw tuples, domains or addresses are printed. Unavailable tables or interface metadata fail the run.

Connection tracking is a sample of retained flows. It can miss untracked or short-lived traffic and clients behind NAT. A loopback source does not identify a particular process. A wildcard listener may still have clients outside the sample window. Check representative usage periods, client configurations, firewall and forwarding rules before changing the binding. Do not enable tracking or change kernel settings to run this tool.

## Public proxy checks

Use an independent, unprivileged candidate on unused loopback ports, with cache disabled and no client traffic. Use only approved public sample names. Keep the configured SOCKS5 endpoint and numeric DoH dial addresses, verify TLS, and check the rendered policy before starting. Compare each remote resolver alone and both in parallel. Use the candidate PID for connection samples. Report only counts, timing and error categories. A connected proxy alone cannot establish egress.

For the Cloudflare route, compare the client IP returned by a CHAOS TXT query for `whoami.cloudflare.` through the candidate with the `ip` field of an HTTPS `/cdn-cgi/trace` response obtained through the same SOCKS5 hop, pinned to the same endpoint and TLS name. Keep addresses in memory only. Record whether both were valid and equal. Treat missing IPs as inconclusive. This does not prove another provider uses the same exit.

For stability, alternate A and AAAA queries for `example.org` and `example.com` over UDP and TCP. Separate first requests from immediate retries and those following idle intervals. Compare results with the same endpoint after idle and inspect the candidate's own established connections. Count SERVFAIL and timeouts even if later rounds succeed. Keep load trials on offline fixtures.

In [the private relay test](../tests/trusted.py), a single SOCKS5 fixture pins two loopback DoH destinations. Match every accepted TLS connection at each destination to the relay's outgoing socket for that specific peer. Check ordered UDP/TCP queries, loss of the first destination, and failure after stopping the relay while the second resolver is still reachable. This establishes the controlled route only. Real endpoint attribution and representative public-policy comparisons remain separate gates.

## Isolated cache and TTL trials

[The bounded trial](../tests/cache_load.py) requires a private Linux network namespace with only loopback, disposable storage, a verified CLI in `target/debug/kokorobox-dns` and absolute paths to already verified binaries. The script has no option for a production DNS target. Use schema 33 with the tested v0.107.72 fixture or 35 with the pinned v1.0.3 fixture. Do not run this against live configuration or expose its temporary listeners.

```sh
python3 -B tests/cache_load.py --core "$MOSDNS" --agh "$AGH" --openssl "$OPENSSL" --schema 33 --expiry --restart-rounds 3
```

The trial uses distinct synthetic A and AAAA answers over UDP and TCP. It counts upstream requests and isolated UDP datagrams, verifies address and TTL on every reply, then checks expiration, DDNS cache bypass and proxy loss. The optional expiry phase separates frontend-only caching from the two-layer cache, including NXDOMAIN, NODATA and backend outage. The workload is bounded at eight client workers. It measures short batches including client overhead, not sustained throughput or maximum production capacity.

Add `--expiry-cycles 40` for about two minutes of repeated refreshes in the private namespace. Each cycle changes four synthetic answers (A/AAAA on a normal name and a DDNS name), then makes the upstream fail for each immediate second lookup over the other transport. Expect four upstream queries for eight client lookups and at most two seconds of TTL. After a three-second gap each new value must appear. The optional range is 2–600 cycles. Stop on the first discrepancy. This checks repeated expiration at low rates and does not estimate peak capacity.

With `--restart-rounds 1..60`, prime 64 A/AAAA keys through AGH, stop the private backend and verify a warm hit, a miss and two expired failures. Start the backend from its snapshot and a fresh AGH on the same test port. Count cold front-end requests and check the remaining TTL. Each burst runs 512 warm UDP/TCP queries with eight workers and requires zero upstream lookups. Short and DDNS records must refresh from the controlled DoH endpoint. The front-end cache stays in memory only. These are burst checks, not a soak test.

In the same isolated environment run `python3 -B tests/service.py --core "$MOSDNS"`. The test substitutes private paths into the service template commands, checks A and B, rejects a mismatched pair, occupies the test UDP port during another B start and verifies cleanup before restoring A. It never runs systemd. Unit permissions, restart limits and real rollback times still need separate acceptance.

## Development rehearsal

The development CLI ran with a separate instance of the installed MosDNS v5.3.4. Only the test processes used the candidate policy. No front-end traffic was redirected.

- The candidate retained the order of the source groups and the original pattern text, including annotated entries. For an offline equivalence check, isolate the network, use only loopback and replace every terminal action with a distinct rejection code. Compare a MosDNS domain set loaded from files against the same expressions inline, selecting one regex at a time. Include a generated name and an unrelated negative control. For literal annotations, test each bare owner. Only a separate counterfactual control may strip the annotation. Never export those names, the source lists or a test CA to the repository.
- Test first-match routing, then the opt-in `fallback` default. By default its local primary accepts any matching IP and its remote secondary is on standby from the start with a 500 ms threshold. Development builds can scope `gray` and `fallback` by ordered rule, require every IP to match, and defer the secondary. In an isolated test with a 250 ms threshold, the delayed reply arrived in 251 ms. Fast local hits did not reach the controlled remote DoH resolver. Mixed IPv4 and IPv6 answers triggered fallback under the strict policy. Both test endpoints enforced their own HTTP path. With controlled DoH responders, the primary accepted a mixed answer, the secondary answered when the primary was late, and losing both paths returned SERVFAIL. An explicit remote rule remained on its own path.
- For the keyword discrepancy, compare the same public name on the backend, candidate and each local endpoint separately with candidate-side caching disabled on the individual probes. Compare CNAME and A independently. The two local endpoints returned identical CNAMEs and different A records in three checks. This explains a possible source of answer variation without identifying the winning endpoint in earlier trials.
- [The rollback test](../tests/agh.py) restarts only a disposable AGH with an empty work directory per stage and a fixed loopback DNS port. A is a separate MosDNS static fixture. B uses the candidate CLI with local TLS fixtures, an isolated SOCKS5 relay and synthetic policies. Check independent markers, blocking, exception, rewrite and outage, then restore A. This is a cold front-end restart test. It does not exercise live reload, production caches, client configuration or a read/write copy of production AGH settings.
- The Rocky run used a temporary copy of the already running AGH v0.107.72 executable, verified byte-for-byte against that process and tested with schema 33. This establishes local identity only. The pinned release test uses a different AGH version and schema 35. Repeat with the intended release binaries and representative cache settings before approval.
