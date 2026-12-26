<div align="center">

<img src="web/icon.png" width="128" height="128" alt="KokoroBox">

# KokoroBox-DNS

A local DNS service for Linux with encrypted upstreams and policy-based routing, powered by [MosDNS](https://github.com/IrineSistiana/mosdns).

[User guide (繁體中文)](docs/guide.zh-Hant.md) · [Roadmap](ROADMAP.md) · [License](LICENSE)

</div>

## Features

- Loopback UDP and TCP with optional DNS over TLS, HTTPS and QUIC
- [Local MosDNS text list imports](docs/guide.zh-Hant.md#匯入本機-mosdns-清單), domain and IP rules, static hosts with optional reverse records, ad blocking and per-route caching with optional [restart snapshots](docs/guide.zh-Hant.md#開發版的快取持久化)
- [Named upstream groups](docs/guide.zh-Hant.md#具名上游群組) with ordered failover and parallel queries
- Direct DoQ upstreams plus DoT and DoH with optional SOCKS5 through [KokoroBox CLI](https://github.com/amamiyakokoro/KokoroBox-CLI)
- Local web console for offline route comparison, [live DNS queries](docs/guide.zh-Hant.md#實際-dns-查詢) and [candidate and rollback files](docs/guide.zh-Hant.md#準備候選與回退檔) without reloading DNS

## Get started

For the Linux x86_64 release candidate, see the [Rocky 8 verification guide](docs/ROCKY.md). MosDNS is supplied separately.

Build from source with Rust 1.85 or later. You can check the [example policy](examples/policy.json) and inspect a query route offline.

```sh
cargo build --locked
bin=./target/debug/kokorobox-dns
"$bin" check examples/policy.json
"$bin" explain examples/policy.json www.example.org A
```

The examples use reserved addresses. Before starting DNS, create a private `runtime/policy.json` with trusted upstream IPs, matching TLS identities and your chosen proxy settings. The development build supports [IP-based DoH and opt-in LAN SOCKS5](docs/guide.zh-Hant.md#開發版的-ip-doh-與區網代理), two parallel TLS endpoints per route and [first-match rules](docs/guide.zh-Hant.md#開發版的優先規則) with [timed fallback](docs/guide.zh-Hant.md#計時回退). Supply a verified [MosDNS v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4) executable separately.

```sh
"$bin" render runtime/policy.json runtime/mosdns.json
"$bin" run runtime/policy.json runtime/mosdns.json /absolute/path/to/mosdns
```

`run` checks the configuration, supervises MosDNS and serves the built-in web console. It leaves system DNS settings unchanged. TLS protects the connection to the resolver. The resolver can still return incorrect answers.

Use `"$bin" doctor runtime/policy.json --wait 8` to check local readiness from another terminal. An optional [systemd template](packaging/systemd/kokorobox-dns@.service) is available for review.

## Web console

`run` binds the console to a random port on `127.0.0.1`. Open the URL and enter the token from `runtime/policy.web/session.json` in a private session. Use `--web-port 18080` for a fixed port or `--no-web` to disable it.

```sh
# Preview the same UI without starting DNS
"$bin" web examples/policy.json --web-dir "$PWD/drafts"
# From a second private terminal
cat drafts/session.json
```

The console needs no Python or separate web files. Saving creates a validated draft and leaves live DNS unchanged. See the [console guide](docs/guide.zh-Hant.md#本機-web-管理) for settings and the optional Python editor.

## Development

```sh
cargo test --locked --offline
python3 -B tests/loopback.py
python3 -B tests/web.py
```

Use `--lang en`, `--lang zh-Hant` or `--lang zh-Hans` before a CLI command to change its messages.
