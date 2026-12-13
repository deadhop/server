<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://deadhop.run/docs/mark-fog.svg">
  <img alt="deadhop mark" src="https://deadhop.run/docs/mark.svg" width="72">
</picture>

# deadhop

**Dials out. Never listens.**

On-chain bitcoin payments from a service with no open port.

[![CI](https://img.shields.io/github/actions/workflow/status/deadhop/server/ci.yml?branch=main&style=for-the-badge&label=ci)](https://github.com/deadhop/server/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-100%25%20lines%20%26%20functions-5fc6b9?style=for-the-badge)](#develop)
[![License](https://img.shields.io/github/license/deadhop/server?style=for-the-badge)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-deadhop.run-e8c547?style=for-the-badge)](https://deadhop.run/docs/)

<picture>
  <source media="(prefers-color-scheme: light)" srcset="https://deadhop.run/shots/payments-overview-light.webp">
  <img alt="The operator Overview: privacy score 100, relays reached through a SOCKS5 proxy, the service running, the chain at block 664, and totals for payments, invoices and addresses" src="https://deadhop.run/shots/payments-overview.webp" width="800">
</picture>

<sub>The operator Overview on a test chain (regtest), not a live shop.</sub>

</div>

> [!WARNING]
> **Beta.** deadhop is beta software, and there could be bugs. It has only been tested with
> small amounts: start small, with sums you can afford to lose. The optional sweeper, [deadhop/wallet](https://github.com/deadhop/wallet), is alpha, an earlier stage still. Known problems are in the
> [open issues](https://github.com/deadhop/server/issues); please report anything else you find.

This is the payment service. It runs next to your bitcoin node, issues invoices, watches the
chain and reports payments, much as BTCPay Server does for simple invoicing. It never listens on
a port. Customers and operators reach it only through Nostr relays, using
[ContextVM](https://contextvm.org) (MCP over Nostr). There is no IP address, HTTP endpoint or
login form to attack. It holds only a watch-only account key, so it cannot spend what it
receives.

## How a payment works

```mermaid
sequenceDiagram
    participant C as Customer's browser
    participant R as Nostr relays
    participant S as deadhop
    participant E as Electrum server (your node)
    C->>R: create_invoice, encrypted and gift-wrapped (with proof of work, unless an operator)
    R->>S: the request, over the service's own outbound connection
    S->>S: checks admission, derives a fresh address
    S->>R: the invoice: address, amount, id
    R->>C: the invoice
    Note over C: the customer pays the address from any wallet
    loop every 10 s
        S->>E: history of each open invoice's address, and the chain tip
    end
    C->>R: get_invoice(id)
    R->>S: get_invoice(id)
    S->>R: detected, then confirmed
    R->>C: detected, then confirmed
```

Every message is NIP-44 encrypted to the recipient and gift-wrapped (NIP-59). Relays see only
ciphertext. The customer never talks to the service directly, and the payment itself never
touches it. They send bitcoin to the address.

| State | Meaning |
| --- | --- |
| `pending` | Waiting for payment |
| `detected` | The full amount has been seen, not yet with enough confirmations |
| `confirmed` | The full amount has at least `DEADHOP_MIN_CONFIRMATIONS` confirmations. Final. |
| `expired` | The lifetime passed before the full amount was seen |

`detected` means the payment has been seen. It may not be final, so release goods only on `confirmed`. The details, including
who may create invoices and how payments are checked, are in
[How it works](https://deadhop.run/docs/how-it-works.html).

<p align="center">
  <img alt="A customer's invoice: 60,000 sats for order 1042, a QR code, the address, Copy address, and expires in 1 hour" src="https://deadhop.run/shots/payments-checkout.webp" width="380">
</p>

### One server, several services

Each service you run (a shop, a booking site, a donations page) can have its own invoice key:
its own npub, its own relays and routes, and its own ledger. Payments still go to the one
wallet, from the one address sequence; the key only decides whose books an invoice goes in.
The original key (`server.nsec`, what `deadhop pubkey` prints) never changes, so apps already
using it keep working. Operators add, rename, archive and restore keys from the dashboard's
Keys tab (the `add_invoice_key` family of tools), up to 7 invoice keys at once. An added key's
secret is kept in `keys/<id>.nsec` in the data directory, and `deadhop pubkey <id>` prints its
public key. Keys are archived, never deleted, so every invoice can always be traced to its key.

## Run it

The easiest way is Docker Compose from [deadhop/stack](https://github.com/deadhop/stack). It
runs the service, an offline wallet that can generate your wallet for you, and the dashboard.

```sh
git clone https://github.com/deadhop/stack && cd stack
# write .env (see the guide), then:
docker compose up -d --build
```

| Start here | |
| --- | --- |
| [Choose a setup](https://deadhop.run/docs/install.html) | How it runs, where payments land, who creates invoices |
| [Your first real payment](https://deadhop.run/docs/first-payment.html) | Compose next to your node, a generated wallet, an invoice paid and seen in Sparrow |
| [Docker Compose](https://deadhop.run/docs/deploy-compose.html) / [systemd](https://deadhop.run/docs/deploy-systemd.html) | Run it on any Linux machine next to your node |
| [Umbrel](https://deadhop.run/docs/deploy-umbrel.html) / [StartOS](https://deadhop.run/docs/deploy-startos.html) | Run it as an app on your node, with your own wallet's key ([which platform offers what](https://deadhop.run/docs/install.html#platform-support)) |
| [Connect your Electrum server](https://deadhop.run/docs/electrum.html) | Fulcrum or electrs, TLS pinning with `deadhop fingerprint` |
| [Hide the service](https://deadhop.run/docs/hide.html) | Proxies, Tor, the offline policy, `DEADHOP_PROXY_LOCKED` |
| [Production checklist](https://deadhop.run/docs/deployment.html) | Everything to check before the first real payment |
| [Configuration](https://deadhop.run/docs/configuration.html) / [Commands](https://deadhop.run/docs/cli.html) / [API](https://deadhop.run/docs/api.html) | Every setting, command and tool |

To build only this repository: `docker build -t deadhop .`, or `cargo build --release --locked`. Each `vX.Y.Z` tag runs `release.yml`, which publishes the image `ghcr.io/deadhop/server:X.Y.Z` (amd64 and arm64).

## Performance

Measured on an Apple M4 Max against a local, ephemeral relay, so the numbers describe the
service rather than a relay.

| Workload | Clean (no loss, p99 < 100 ms) | Losing requests from | Crashed? |
| --- | --- | --- | --- |
| `get_info` | 3,000/s (180,000/min) | 4,000/s (6.1% unanswered) | No, up to 8,000/s |
| `get_invoice` | 3,000/s (180,000/min) | 4,000/s (2.5% unanswered) | No, up to 8,000/s |
| `create_invoice` | 200/s (12,000/min) up to about 24,000 open invoices | 400/s (35.8% unanswered once about 35,000 are open) | No, up to 3,200/s |
| Default limits | 1,200/min, as configured | none: extra calls are refused with `rate_limited` | No |

No request rate crashed the service. Past its capacity it drops the excess and recovers as
soon as the load falls.

## The deadhop repositories

```mermaid
flowchart LR
    server["deadhop/server<br/>the service + shared crates"]
    js["deadhop/js<br/>client, components, dashboard, console"]
    lnaddr["deadhop/lnaddr"]
    wallet["deadhop/wallet"]
    relay["deadhop/relay"]
    stack["deadhop/stack<br/>compose file, dev stack"]
    lnaddr -- "Rust crates (git)" --> server
    wallet -- "Rust crates (git)" --> server
    js -- "talks to, over Nostr" --> server
    stack -- "builds" --> server & js & wallet
    relay -. "carries its traffic" .-> server
```

| Repository | What it holds |
| --- | --- |
| **deadhop/server** (this one) | The payment service, and the shared crates the other Rust tools build on |
| [deadhop/js](https://github.com/deadhop/js) | `@deadhop/client`, `@deadhop/react`, `@deadhop/solid`, `@deadhop/svelte`, the dashboard and the console |
| [deadhop/stack](https://github.com/deadhop/stack) | The Docker Compose file, and the regtest stack for development |
| [deadhop/umbrel](https://github.com/deadhop/umbrel) | deadhop's community app store for umbrelOS |
| [deadhop/deadhop-payments-startos](https://github.com/deadhop/deadhop-payments-startos) | The StartOS package |
| [deadhop/lnaddr](https://github.com/deadhop/lnaddr) | A Lightning address (LUD-16) for a node with no public address |
| [deadhop/relay](https://github.com/deadhop/relay) | A Nostr relay that carries one deadhop service's traffic and nothing else |
| [deadhop/wallet](https://github.com/deadhop/wallet) | The optional sweeper: send, PayJoin or CoinJoin to your cold wallet |
| [deadhop/site](https://github.com/deadhop/site) | https://deadhop.run and every component's docs |
| [deadhop/brand](https://github.com/deadhop/brand) | Logo, icons, fonts and the brand guide |

## Develop

You need Rust 1.99, [`just`](https://github.com/casey/just) and
[`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov).

```sh
just check           # rustfmt, clippy -D warnings, tests with 100% lines and functions: the service and each crate
just test            # the service's tests with the coverage gate
just live-electrum   # read-only check of a real Electrum server named in .env.local (gitignored)
```

Unit tests are hermetic. They use an in-process relay, a scripted Electrum server (plain and TLS), and
in-process SOCKS5, HTTP and HTTPS proxies. Real payments on regtest (bitcoind, Fulcrum, a relay
and Chrome) run from [deadhop/stack](https://github.com/deadhop/stack) with `just clone`, `just up`,
`just server` and `just e2e`.

```
.
├── crates/         shared crates: tlspin, net, cvm, electrum, common, netengine
├── fixtures/       route-patterns.json: the routing contract shared with @deadhop/network-ui
├── src/            app, config, db, manage, mcp, pow, service, settings, …
├── tests/          binary tests, live Electrum and I2P tests, snapshots, fixtures
├── Cargo.toml
├── Dockerfile
├── justfile
└── SECURITY.md
```

Other repositories use the crates. deadhop/lnaddr and deadhop/wallet depend on
`crates/*` through git, so a change to a crate's public API needs a follow-up
there. After it merges, they move with `just update-server-crates`. Each crate has its own
`Cargo.lock` and its own 100% gate in `just check`.

`fixtures/route-patterns.json` is a contract. deadhop/js keeps a copy for
`@deadhop/network-ui`'s tests, so change both together.

## Not built yet

- SPV verification (merkle proofs against a header chain), to trust the Electrum server less.
- Push notifications instead of polling; webhooks for shop back ends.
- An invoice-only key role, so a shop back end can create invoices without a key that can also
  manage the service. Today that takes an operator key.
- Taproot (BIP-86) receive addresses.

## Security

[SECURITY.md](SECURITY.md) has the threat model, the findings and their status, the
remote-management rules, the open risks and the deployment checklist.

## Agent skills

This repository ships [agent skills](https://deadhop.run/docs/skills.html) for Claude Code,
Codex, Cursor and other agents that read `SKILL.md`:

```sh
npx skills add deadhop/server
```

| Skill | Use it to |
| --- | --- |
| `deadhop-server-operate` | configure, hide and troubleshoot the payment service: Electrum pinning, wallet key, operators, the production checklist |
| `deadhop-server-develop` | change this repository: the 100% coverage gate, snapshots, and the follow-ups in deadhop/lnaddr, deadhop/wallet and deadhop/js |

Install one with `--skill <name>`. Every deadhop skill is listed on
[Agent skills](https://deadhop.run/docs/skills.html).

## Contributing

Issues and pull requests are welcome here. CI runs `just check` on every pull request; run it
before you push. Doc changes go to [deadhop/site](https://github.com/deadhop/site).

## License

[MIT](LICENSE).
