<div align="center">

<img src="web/icon.png" width="128" height="128" alt="KokoroBox">

# KokoroBox-DNS

A local DNS service for Linux with encrypted upstreams and policy-based routing, powered by [MosDNS](https://github.com/IrineSistiana/mosdns).

[User guide (繁體中文)](docs/guide.zh-Hant.md) · [Roadmap](ROADMAP.md) · [License](LICENSE)

</div>

## Features

- Loopback UDP and TCP with optional DNS over TLS, HTTPS and QUIC
- Domain and IP rules, static records, ad blocking and per-route caching
- Encrypted DoT and DoH upstreams with optional SOCKS5 through [KokoroBox CLI](https://github.com/amamiyakokoro/KokoroBox-CLI)
- Local web console for previewing changes and saving drafts without reloading DNS

## Get started

Build with Rust 1.85 or later. You can check the [example policy](examples/policy.json) and inspect a query route offline.

```sh
cargo build --locked
bin=./target/debug/kokorobox-dns
"$bin" check examples/policy.json
"$bin" explain examples/policy.json www.example.org A
```

The examples use reserved addresses. Before starting DNS, create a private `runtime/policy.json` with trusted upstream IPs, matching TLS hostnames and your chosen proxy settings. Supply a verified [MosDNS v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4) executable separately.

```sh
"$bin" render runtime/policy.json runtime/mosdns.json
"$bin" run runtime/policy.json runtime/mosdns.json /absolute/path/to/mosdns
```

`run` checks the generated configuration and starts MosDNS in the foreground. It leaves system DNS settings unchanged. TLS protects the connection to the resolver. The resolver can still return incorrect answers.

## Development

```sh
cargo test --locked --offline
python3 -B tests/loopback.py
python3 -B tests/web.py
```

The web console and Python tests require Python 3.10 or later. See the [guide](docs/guide.zh-Hant.md) for proxy setup, local administration and isolated integration tests.
