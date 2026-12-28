<div align="center">

<img src="web/icon.png" width="128" height="128" alt="KokoroBox">

# KokoroBox-DNS

A local DNS service for Linux with encrypted upstreams and policy-based routing, powered by [MosDNS](https://github.com/IrineSistiana/mosdns).

[User guide (繁體中文)](docs/guide.zh-Hant.md) · [Roadmap](ROADMAP.md) · [License](LICENSE)

</div>

## Features

- Loopback UDP and TCP with optional DNS over TLS, HTTPS and QUIC
- [Local MosDNS text list imports](docs/guide.zh-Hant.md#匯入本機-mosdns-清單), domain and IP rules, static hosts with optional reverse records, ad blocking and [per-group cache sizes](docs/guide.zh-Hant.md#群組快取筆數) and [cache TTL limits](docs/guide.zh-Hant.md#限制後端快取-ttl) (development build) with optional [restart snapshots](docs/guide.zh-Hant.md#開發版的快取持久化)
- [Record-type filters and exceptions](docs/guide.zh-Hant.md#依記錄類型過濾) and [CNAME target blocking](docs/guide.zh-Hant.md#過濾上游-cname-目標) with an optional NODATA response (development build)
- [Route the same domain to different upstreams by record type](docs/guide.zh-Hant.md#按網域和記錄類型分流) (development build)
- [Per-domain AAAA suppression and dual-stack exceptions](docs/guide.zh-Hant.md#按網域控制-aaaa) (development build)
- [Offline answer simulation](docs/guide.zh-Hant.md#離線試算回覆-ip) for A and AAAA samples, plus [mixed IP replies, negative answers and failures](docs/guide.zh-Hant.md#負面回答與故障試算) across parallel and backup upstreams
- [Named upstream groups](docs/guide.zh-Hant.md#具名上游群組) with parallel queries, ordered failover, [opt-in concurrent standby](docs/guide.zh-Hant.md#群組同步待命), [answer IP allowlists](docs/guide.zh-Hant.md#限制群組回覆-ip) and [optional retries for missing addresses](docs/guide.zh-Hant.md#空位址備援) (development build)
- [Per-upstream idle timeouts and opt-in DoT pipelining](docs/guide.zh-Hant.md#上游連線設定) (development build, core behavior unverified)
- Direct DoQ and opt-in [DoH3 configuration](docs/guide.zh-Hant.md#直連-doh3-上游) (handshake unverified), plus DoT and DoH with optional SOCKS5 through [KokoroBox CLI](https://github.com/amamiyakokoro/KokoroBox-CLI)
- Local web console for offline route comparison, [live DNS queries](docs/guide.zh-Hant.md#實際-dns-查詢) and [candidate and rollback files](docs/guide.zh-Hant.md#準備候選與回退檔) without reloading DNS

## Get started

The [0.4.0 Linux x86_64 package](https://github.com/amamiyakokoro/KokoroBox-DNS/releases/tag/0.4.0) includes [MosDNS v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4) and [AdGuard Home v1.0.3](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.3). [Verify the archive](docs/ROCKY.md#verify-before-execution) and keep `cores/` beside `kokorobox-dns`. No separate core installation or runtime download is needed. The published 0.2.0 archive predates this change.

Use a private policy with trusted upstream IPs and matching TLS identities. The examples use reserved addresses.

```sh
bin=./kokorobox-dns
"$bin" render runtime/policy.json runtime/mosdns.json
"$bin" run runtime/policy.json runtime/mosdns.json
```

`run` verifies the bundled MosDNS, supervises it and serves the built-in console. System DNS stays unchanged. TLS protects the connection to the resolver. The resolver can still return incorrect answers.

AdGuard Home is an optional, separate front end. Point its upstream at the policy's loopback listener and review its own listeners and access controls. Start it separately with an existing configuration and private work directory.

```sh
"$bin" agh "$PWD/runtime/AdGuardHome.yaml" "$PWD/runtime/agh" --check-config
"$bin" agh "$PWD/runtime/AdGuardHome.yaml" "$PWD/runtime/agh"
```

Use `"$bin" doctor runtime/policy.json --wait 8` to check local readiness from another terminal. An optional [systemd template](packaging/systemd/kokorobox-dns@.service) is available for review.

## Web console

`run` binds the console to a random port on `127.0.0.1`. Open the URL and enter the token from `runtime/policy.web/session.json` in a private session. Use `--web-port 18080` for a fixed port or `--no-web` to disable it.

```sh
# Preview the same UI without starting DNS
"$bin" web rocky-smoke.json --web-dir "$PWD/drafts"
# From a second private terminal
cat drafts/session.json
```

The console needs no Python or separate web files. Saving creates a validated draft and leaves live DNS unchanged. See the [console guide](docs/guide.zh-Hant.md#本機-web-管理) for settings and the optional Python editor.

## Development

Build with Rust 1.85+. A source build produces the CLI alone. For development, pass an absolute path to a trusted MosDNS after the configuration path or use the complete package layout.

```sh
cargo build --locked
./target/debug/kokorobox-dns check examples/policy.json
./target/debug/kokorobox-dns explain examples/policy.json www.example.org A
```

```sh
cargo test --locked --offline
python3 -B tests/loopback.py
python3 -B tests/web.py
```

Use `--lang en`, `--lang zh-Hant` or `--lang zh-Hans` before a CLI command to change its messages.
