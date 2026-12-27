# tam — Personal L3 Overlay Mesh Network

`tam` connects your Linux servers, home server, and desktop into a private L3 overlay mesh without a central control server. It ships as one static Linux binary managed from the CLI, with optional mobile access through a proxy on a mesh entry node.

- **Multi-transport and multi-hop:** obfuscated UDP, TCP, and WebSocket-over-TLS (`wss`), automatic relay transit, and failover across links and transports while keeping end-to-end encrypted sessions alive.
- **Decentralized signed roster:** an administrator key signs network membership, settings, and access policy in one shared roster document propagated between neighbors. Every peer sees public node IDs and key hashes, while each node can decrypt only its own section. Live link topology is announced independently by the nodes themselves in node-signed link-state advertisements (LSAs).
- **Fine-grained access and routing:** directional additive rules (`--tcp`, `--udp`, `--icmp`, `--exit`, `--lan`), local `.tam` DNS and custom service aliases, explicit per-prefix IPv4 routes, a local SOCKS5/HTTP proxy, a fail-closed desktop VPN, Docker/Podman bridge access, and optional Trojan/WSS mobile profiles for `sing-box`.

**Scope and boundaries:** `tam` is designed for a single owner and up to 254 Linux (`amd64`/`arm64`) mesh nodes; phones connect via existing `sing-box`-compatible clients rather than joining the L3 mesh directly. Multi-tenant public VPN hosting, Tor-style anonymity, and custom mobile apps are out of scope.

[Networking & Operations](docs/networking.md) · [Architecture](ARCHITECTURE.md)

## Quick Start

Building from source requires Go 1.27+ on Linux (`bin/tam`):

```sh
make build
```

Initialize the network on your admin machine, install the system service (systemd or OpenRC), then join a public server (`edge-1`). In a laptop-behind-NAT + VPS setup, make sure the VPS's advertised UDP port is reachable from the internet:

```sh
# On your laptop / admin machine
sudo ./tam init --name laptop
sudo ./tam install
# If install added your user to the tam-control group, sign out and back in.

# On the server (edge-1)
sudo ./tam join

# Back on the admin machine (paste the join request over a trusted channel)
tam invite edge-1 --relay --tcp

# Finish on edge-1 once join applies the roster
sudo ./tam install
```

Treat interactive `join` requests as sensitive and pass them only over a trusted channel—they include a one-time delivery secret. `tam invite` attempts direct UDP delivery to the waiting `join` process and prints an invitation token to paste if direct delivery is unreachable. Pasting the token only delivers the invitation: downloading the initial roster still requires a reachable UDP path in at least one direction, or outbound TCP from the new node to an existing peer (WSS alone is not sufficient for initial `join`). Use `--addr IP:PORT` (or `[addr]:port` for IPv6) to override detected addresses, or `--prepare` / `--request-file` / `--invite-file` for non-interactive handoff.

Verify connectivity:

```sh
tam status
tam ping edge-1 --count 4
tam ssh edge-1          # or: ssh edge-1.tam
```

## Common Scenarios

Detailed flags and options live in the built-in CLI help (`tam help`, `tam help <command>`, `tam <command> --help`).

### Groups and Access Control

Node roles (`--relay`, `--exit`, `--lan`) enable services on a host, while directional rules grant access between nodes or groups. Rules are strictly additive—there are no deny overrides.

`tam init` creates two editable groups and two default rules:

```sh
tam allow add @trusted to @members --tcp all --udp all --icmp --lan
tam allow add @members to @exits --exit
```

- `@trusted` contains the initial node unless you pass `tam init --restricted`.
- `@exits` is the shared exit group.
- `@members` is a built-in selector matching all mesh nodes (excluding mobile profiles).

Create application groups and grant only the ports each service needs:

```sh
tam group create front edge-1 edge-2
tam allow add @front to home --tcp 3000,3001
tam allow rm @front to home --tcp 3001
tam allow list edge-1 to home
```

On any node (without the network key), `tam allow local` shows the effective inbound and outbound grants currently applied on that machine.

### Selective Internet Exit and Desktop VPN

Enable an exit node and place it in `@exits` (or grant `--exit` to specific nodes/groups). Add `--exit-ipv6` on exits that have working IPv6 uplink connectivity and `net.ipv6.conf.all.forwarding = 1` to also tunnel public IPv6 in full-tunnel VPN mode (upgrade the exit, admin machines, and peers with `exit` access to that exit before enabling `--exit-ipv6`, since older binaries reject the new roster flag):

```sh
tam invite exit-1 --exit --groups exits
# Optional: enable full-tunnel L3 IPv6 VPN exit (requires net.ipv6.conf.all.forwarding = 1 on exit-1)
tam node set exit-1 --exit-ipv6
# Optional bandwidth cap in Mbps (0 removes the cap)
tam node set exit-1 --exit-max-mbps 40
```

**Explicit IPv4 routes** send selected public prefixes through a pinned exit without changing the host's default route:

```sh
tam route set 93.184.216.0/24 via exit-1
tam route list
tam route rm 93.184.216.0/24
```

**Local proxy** (`127.0.0.1:1080`) speaks SOCKS5 and HTTP CONNECT (supporting public IPv4 and IPv6 egress on any exit). Select a default exit or pick one per request via username:

```sh
tam exit use exit-1
curl -x http://127.0.0.1:1080 https://example.org/
curl -x socks5h://exit-1@127.0.0.1:1080 https://example.org/
```

**Full-tunnel desktop VPN** routes default external IPv4 traffic, external DNS, and—when the selected exit enables `--exit-ipv6`—public IPv6 traffic through the selected exit (explicit `tam route` prefixes keep their own pinned exits and take priority), blocks direct internet egress (fail-closed kill switch) and keeps external IPv6 immediately unreachable on IPv4-only exits, and keeps connected LANs reachable. `tam` automatically switches paths or transports to the same exit, but never silently switches to a different exit: if the selected VPN exit becomes unreachable, default external traffic is blocked until it recovers or you choose another exit with `tam exit use` or `tam vpn on --exit` (explicit routes to other reachable exits keep working, while an explicit route whose exit is revoked or disabled stays blocked even when the VPN exit is healthy):

```sh
tam exit
tam vpn on --exit exit-1
tam vpn status
tam vpn off
```

On GNOME 48, build and install the Quick Settings toggle from [desktop/tam-vpn@tam.local](desktop/tam-vpn@tam.local/):

```sh
make gnome-extension
gnome-extensions install --force bin/tam-vpn.shell-extension.zip
```

Log out and back in so GNOME Shell discovers the extension (reboot if `systemd --user` did not restart and `id -nG` still lacks `tam-control`), then enable it:

```sh
gnome-extensions enable tam-vpn@tam.local
```

### Home Server: DNS, LAN Proxy, and Containers

Every node resolves `.tam` names (such as `home.tam`, `git.home.tam`, and `node-2.tam`) for peers visible in its view. With `systemd-resolved` stub mode, `tam` configures `.tam` routing automatically; for `dnsmasq` or other resolvers, see [DNS integration](docs/networking.md#dns-systemd-resolved-and-other-resolvers).

Point a custom domain name at a mesh node for itself and peers with TCP access to it:

```sh
tam dns set app.example.net home
```

Expose a private LAN behind `home` through the SOCKS5 proxy (all ports on RFC 1918 / ULA addresses reachable from `home`):

```sh
tam node set home --lan
tam allow add laptop to home --lan
curl -x socks5h://home@127.0.0.1:1080 http://192.168.1.1/
```

Docker and Podman containers can reach the mesh through the host's identity by adding `--bridge IFACE=CIDR` to `tam daemon`; see [Docker and Podman bridges](docs/networking.md#docker-and-podman-bridges).

### Transports and Mobile Access

Nodes try configured transports in order: UDP, TCP, then WSS. Enable TCP alongside UDP with `--tcp` (or a dedicated `--tcp-addr`), and customize background relay peering with `--relays`, `--all-relays`, or `--no-relays`. Flags `--no-addr`, `--no-tcp`, and `--no-wss` remove that node's own listening endpoints; the node can still dial another peer's TCP or WSS endpoint as a client.

For WebSocket-over-TLS behind Nginx or Caddy and Trojan/WSS mobile profiles for `sing-box`, see [Networking & Operations](docs/networking.md).

### Diagnostics and Administration

Daily local commands never prompt for the network key:

| Command | Purpose |
|---|---|
| `tam status` | Local mesh, VPN, DNS, explicit routes, live peer paths, and issues |
| `tam ping PEER` | End-to-end encrypted RTT, packet loss, and observed path in both directions |
| `tam check [PEER] [--tcp PORT]` | Local readiness and DNS, transport probes, [path diagnostics](docs/networking.md#diagnosing-a-connection), or TCP port test |
| `tam node list` | Locally visible node names and mesh IPv4/IPv6 addresses |
| `tam allow local` | Effective inbound and outbound grants applied on this host |

Administrative commands use the password-encrypted network key in `~/.tam/admin.key`. Entering the password unlocks a local in-memory helper session for 4 hours by default (configurable with `tam admin unlock --ttl`, cleared with `tam admin lock`, inspected with `tam admin status`; scripts can pass `--password-fd`).

| Command | Purpose |
|---|---|
| `tam network` | Network-wide dashboard: all nodes, roles, groups, services, and parallel peer health |
| `tam node show NODE` | Full node card: addresses, groups, endpoints, mobile entry, and live health |
| `tam node set / replace / rm` | Edit settings, replace keys while keeping ID/rights, or revoke a node |
| `tam allow list [SRC to DST]` | List all source rules or explain compiled effective rights for a pair |

Most commands support `--json` for scripting. Inspect daemon logs with `sudo journalctl -u tam.service -b`.

## Threat Model

| Threat | Mitigation |
|---|---|
| DPI, throttling, or protocol blocking | UDP/TCP obfuscation envelope, transport failover, and WSS behind a normal HTTPS site |
| IP address blocking | Multi-hop relay transit and alternate endpoints/nodes |
| Compromised relay node | End-to-end Noise IK encryption hides IP payloads; key revocation via signed roster |
| Compromised infrastructure/service node | Least-privilege compiled `NodeView` exposes only that node's grants and needed peers; full source stays admin-only |
| Active probing of listeners | Silent drop on unauthenticated Noise handshakes and unmasked/invalid envelopes |
| Stolen owner device | Node key revocation (`tam node rm`); network key is encrypted with Argon2id + AEAD |

**Residual risks and assumptions:** A compromised node reveals its own view and can exercise its granted permissions until revoked. A malicious relay can drop or delay packets and manipulate link metrics. An exit node sees external destinations—application integrity and confidentiality still rely on TLS and SSH. `exit` filters destinations by address class (globally routable public IPv4/IPv6) while blocking private ranges (`RFC 1918`, `CGNAT`, `ULA`); if an exit runs inside a LAN with globally routable IPv6 neighbors, isolate them at the host or router firewall. Revoking a node stops new sessions and updates, but its old key can still decrypt historical sections already captured for it. If the network key itself is compromised, create a new network.

## Building and Testing

```sh
make build        # Static Linux binary at bin/tam
make test         # Format check, import guards, and unit/sim tests
```

For the full verification suite (`test-debug`, `test-race`, `lint`, `integration`, `fuzz-short`, `bench`, `check-docs`), see [Architecture](ARCHITECTURE.md#verification-tools).

Next steps:
- [Networking & Operations](docs/networking.md) — WSS behind Nginx/Caddy, mobile `sing-box` setup, Linux DNS/firewall/sysctl/Docker details, and recovery runbooks.
- [Architecture](ARCHITECTURE.md) — package layout, deterministic single-owner engine, critical invariants, and test infrastructure.
