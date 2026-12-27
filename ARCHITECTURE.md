# Architecture

This document explains how `tam` is structured, the invariants contributors must preserve, why key design choices were made, and how changes are verified. Exact wire layouts and binary schemas are defined by the Go codecs and their adjacent comments, verified by independent vectors in [testdata/vectors/](testdata/vectors/README.md).

## Execution Model: Single-Owner Deterministic Engine

The core principle of `tam` is strict separation between protocol state and OS I/O:

- **`internal/node` is a single-owner, purely event-driven state machine** ([node/loop.go](internal/node/loop.go), [node/types.go](internal/node/types.go)). It performs no I/O, spawns no goroutines, reads no system clock, and never calls implicit RNGs (`Env.Rand` supplies all randomness).
- **One step cycle:** adapters push inputs into `Loop` (`completions`, `control`, `packets`, backpressured `tun`, and coalesced atomic flags for kernel/network/stream loss). The single owner calls `Loop.Step(clock, &actions)`, which feeds events into `Engine.Handle(now, event, &actions)` and returns `Action` values (`Persist`, `ApplyPolicy`, `Send`, `WriteTun`, `ReplyControl`, `RosterWork`, `ReadInterfaceTraffic`).
- **Linux runtime** ([daemon/daemon_linux.go](internal/daemon/daemon_linux.go)) wraps `Loop` with bounded worker goroutines for TUN, UDP, TCP/WSS streams, nftables/netlink policy, storage, DNS, proxies, and the Unix control socket.
- **Deterministic simulator** ([sim/world.go](internal/sim/world.go)) runs the exact same `node.Engine` against a virtual clock, virtual network, deterministic PRNG, and fault injection. Identical seeds and inputs yield identical event ordering and trace metadata.
- **Static determinism check:** [tools/check/main.go](tools/check/main.go) runs on every `make test` and validates the engine packages (`node`, `buffer`, `session`, `wire`, `roster`, `keys`, `acl`, `ipcheck`, `routing`): it rejects `crypto/rand`, `math/rand`, and `math/rand/*` imports across engine packages, rejects I/O imports (`os`, `syscall`, `net` other than `net/netip` and `net/url`), goroutines (`go`), and system-clock calls (`time.Now`, `time.Since`, `time.Sleep`, timers) in non-test engine files, and prevents `internal/testnet` from leaking into production code.

## Package Map

| Layer | Packages | Responsibility |
|---|---|---|
| Deterministic engine | [node](internal/node/types.go), [routing](internal/routing/graph.go), [ipcheck](internal/ipcheck/ipcheck.go) | Link/E2E sessions, probing, link-state routing, DRR+CoDel queues, policy state machine, pre-TUN IP checks |
| Wire & crypto | [wire](internal/wire/wire.go), [buffer](internal/buffer/buffer.go), `session` (`noise`, `envelope`), [keys](internal/keys/keys.go), `join` | Bounded binary codecs, zero-alloc buffer pool, Noise IK/N, UDP/TCP obfuscation, key derivation, join tokens |
| Roster & policy | [roster](internal/roster/doc.go), [acl](internal/acl/compile.go), `rostersync`, `admin` | Signed DAG roster container, group/rule compiler into per-node `NodeView`, history sync, encrypted admin key & unlock session |
| Linux adapters | [daemon](internal/daemon/daemon_linux.go), [linuxio](internal/linuxio/udp_linux.go), [netpolicy](internal/netpolicy/network_linux.go), `proxy` | Worker loops, TUN/UDP/TCP/WSS I/O, nftables/netlink/conntrack/RPDB, `systemd-resolved`, SOCKS5/HTTP/Trojan proxies |
| Interface & tests | `ctl`, `cli`, [sim](internal/sim/world.go), `netnstest`, `testnet` | Versioned local control socket (`schema_version = 1`), CLI & built-in help, simulator, Linux netns test harness |

## Critical Invariants

### 1. Durable `BootEpoch`, Two-Layer Noise IK, and Fixed 1280 MTU

- **Durable `BootEpoch` before networking:** On startup (`Starting` -> `WaitingStorage` -> `BootReady`), a node increments and durably persists its own `BootEpoch` before sending or accepting session traffic ([node/node.go](internal/node/node.go)). Each live responder tracks an in-memory `InitReplay` window over `(bootEpoch, seq)` per peer ([session/init.go](internal/session/init.go)), rejecting replayed handshakes across initiator restarts. If the responder itself restarts, its in-memory window resets and a replayed `INIT` can receive a fresh `RESP`, but a recorded confirmation cannot complete a session under the responder's new ephemeral keys. Rolling back a VM snapshot rewinds a node's persisted `BootEpoch` against live peers, breaking replay protection and requiring a fresh identity via `node replace`.
- **Two independent Noise IK sessions:** Mesh IP traffic always uses separate link and E2E `Noise_IK_25519_AESGCM_BLAKE2s` sessions, even on direct hops ([node/types.go](internal/node/types.go)). Relays decrypt and re-seal only the link layer while decrementing TTL; E2E sessions survive path and transport failovers.
- **Fixed 1280 MTU:** `tam0` uses MTU 1280 ([wire/wire.go](internal/wire/wire.go)). UDP carries `DATA` only after bidirectional full-size MTU probes succeed without fragmentation.

### 2. Buffer Ownership, `tamdebug`, Zero-Alloc DATA, and Completion Budgets

- **Fixed buffer pool & single-owner leases:** [buffer/buffer.go](internal/buffer/buffer.go) preallocates a fixed slot array (`Acquire` never blocks or grows). Passing a `Buffer` in an `Event` or `Action` transfers ownership completely; `Loop.PushPacket` releases dropped buffers immediately on queue overflow ([node/loop.go](internal/node/loop.go)).
- **`tamdebug` guards:** `-tags tamdebug` enables generation-checked lease validation and `0xa5` poisoning ([buffer/debug.go](internal/buffer/debug.go)), plus panics on invalid overlapping slices during in-place wire encoding ([wire/overlap_debug.go](internal/wire/overlap_debug.go)).
- **Zero allocations on steady DATA:** Bidirectional steady-state DATA delivery must perform **0 heap allocations**, enforced by `TestE2EDataSteadyStateAllocations` ([sim/e2e_bench_test.go](internal/sim/e2e_bench_test.go)).
- **Completion queue invariant:** `Loop.completions` has capacity `MaxOperations` ([node/operations.go](internal/node/operations.go)). Cancelled operations retain their slot until the adapter delivers the completion, guaranteeing `PushCompletion` never blocks or overflows.

### 3. Policy Application and Crash Safety

Roster updates and local route/VPN edits serialize through one `policyTransition` barrier ([node/roster_accept.go](internal/node/roster_accept.go)), with distinct persistence paths:

- **Roster updates:** Atomically persist `Target` + `PolicyPending = true` -> pause affected `DATA` -> `ApplyPolicy` drains queued TUN writes on the same worker ([daemon/daemon_linux.go](internal/daemon/daemon_linux.go)), commits one atomic nftables batch in `inet tam_acl` ([netpolicy/nft_linux.go](internal/netpolicy/nft_linux.go)), and deletes conntrack entries that lost authorization -> `PolicyDone` -> durably clear `PolicyPending = false` -> resume `DATA` and advertise the revision. Roster edits that do not change effective kernel policy (`rostersync.KernelEqual`) take the fast path (`PolicyPending = false`) without rewriting nftables.
- **Local route and VPN edits:** Persist their own local intent files independently and enter `policyTransition` directly at `ApplyPolicy`, synchronizing the TUN qdisc (`netpolicy.SyncTUNQdisc`), draining unread kernel TUN backlog, and running `Loop.FenceTUN` to discard stale TUN reads for affected destinations before updating kernel routes and conntrack.
- **Restart & crash recovery:** On startup with `PolicyPending = true`, the engine reapplies `Target` with `ResetConnections = true`, flushing all tam-marked conntrack entries before enabling `DATA`. On a clean restart (`PolicyPending = false`), filters restore while preserving authorized **conntrack** entries (L3 flows can continue), whereas in-process TCP proxies (local SOCKS5/HTTP, mesh SOCKS5, and mobile Trojan/WSS) close when the daemon stops ([daemon/runtime_linux.go](internal/daemon/runtime_linux.go)).

### 4. Signed DAG Roster and Least-Privilege Compilation

- **DAG history:** Signed `FormatVersion = 2` headers carry sorted parent revisions (`Version` + `SHA-256(Header||Signature)`) and an Ed25519 signature over the header and body hash ([roster/header.go](internal/roster/header.go)). Nodes verify ancestry from header chains without retaining old bodies.
- **Encrypted per-node views:** [acl/compile.go](internal/acl/compile.go) expands groups and directional rules into canonical per-node `NodeView` plaintexts containing only that node's grants, admitted peers, and needed dial addresses/names. Each section (admin `Source`, per-node `NodeView`, optional service module) is wrapped with a fresh Noise N key and ChaCha20-Poly1305 ([roster/doc.go](internal/roster/doc.go)).
- **Revocation without decryption & explicit conflicts:** Public `Service.Members` stores key hashes so a node detects removal or replacement without decrypting sections. Concurrent admin edits produce competing heads tracked in `Branches`; edits stay blocked until resolved explicitly via `tam roster resolve`.

### 5. Fail-Closed Routing, Pre-TUN Checks, and Service Isolation

- **Pre-TUN IP validation:** After E2E decryption, `internal/ipcheck` binds inner IP addresses (and single-level ICMP error quotes) to authenticated E2E `Src`/`Dst` and, for external exit replies, `ExpectedExit(D)` ([ipcheck/ipcheck.go](internal/ipcheck/ipcheck.go)). IPv4 source-route options, IPv6 routing headers, and fragmented ICMP are rejected before Linux sees the packet.
- **Policy routing & conntrack authorization:** `tam` isolates its routes in a dedicated routing table ([netpolicy/rules_linux.go](internal/netpolicy/rules_linux.go)) and uses distinct marks for outer transport sockets, proxy/DNS sockets, and conntrack flow authorization ([linuxio/udp_linux.go](internal/linuxio/udp_linux.go), [netpolicy/network_linux.go](internal/netpolicy/network_linux.go), [netpolicy/exit_linux.go](internal/netpolicy/exit_linux.go)). Only newly authorized flows (initial TCP SYN without ACK, or allowed UDP/Echo) receive the conntrack mark, preventing `nf_conntrack` loose tracking from reviving revoked sessions.
- **Fail-closed protected prefixes:** Mesh subnets and explicit IPv4 routes remain guarded in `inet tam_acl` across VPN-off and `tam0` loss, and are pre-armed at boot by `tam-boot-guard`.
- **Service isolation, exit quotas, and diagnostic limits:** Remote SOCKS5 (`exit`/`lan`) binds exclusively to each node's IPv6 service address `::2:1080` ([roster/addresses.go](internal/roster/addresses.go)), matched ahead of general port rules in nftables. DNS context (local `.tam` catalog vs remote exit recursion) is chosen strictly by verified source identity/interface. Exit nodes enforce per-peer and per-gateway active connection quotas directly inside `inet tam_acl` ([netpolicy/budget_linux.go](internal/netpolicy/budget_linux.go)), and diagnostic probes share a daemon send token bucket ([node/diagnostics.go](internal/node/diagnostics.go)).

### 6. Link-State Routing and External Contracts

- **Link-state graph:** Active links are tracked via periodic probes (UDP RTT/loss) and `LINK_ACK` stream progress. Nodes exchange node-signed LSAs; [routing/graph.go](internal/routing/graph.go) builds a directed graph from mutually advertised links where only `relay` nodes forward transit traffic, targeting sub-1.5 s TCP failover when a warm standby path exists.
- **TCP and WSS** share a [limit of 128 concurrent mesh connections per daemon](internal/daemon/streams_linux.go). Incoming and outgoing connections count, including standby links. UDP links use no slots.
- **External CLI/control contracts:** The GNOME Quick Settings extension ([desktop/tam-vpn@tam.local](desktop/tam-vpn@tam.local/)) depends on `tam vpn status|on|off --json` (`schema_version = 1`; [ctl/protocol.go](internal/ctl/protocol.go)). Systemd units ([deploy/systemd/](deploy/systemd/)) invoke `tam daemon` and `tam boot-guard`. Keep these interfaces backwards-compatible.

## Key Design Rationale

These choices are backed by Linux lab and VM measurements during development:

- **AES-256-GCM + UDP DATA header mask:** On x86_64 hosts with hardware AES, AES-256-GCM reduced daemon CPU per delivered packet by ~4–10% at high 1280-byte packet rates and 2–9% per Mbps on a single-vCPU VPS. Masking the 16-byte cleartext UDP DATA header instead of adding a third AEAD layer reduced daemon CPU per delivered packet by ~10.7–12.5% on an Intel N100 at 48k 1280-byte req/s (within noise at lower rates), while link AEAD still guarantees integrity ([node/udp_envelope.go](internal/node/udp_envelope.go)).
- **Adaptive `LINK_ACK` stream window (32–128 KiB):** On TCP and WSS, `LINK_ACK` caps unacknowledged inner bytes independently of OS TCP and reverse-proxy buffers, preventing bufferbloat during failover. The window grows only when window-limited without queue buildup and halves when probe RTT exceeds `minRTT + 25 ms` ([node/stream_flow.go](internal/node/stream_flow.go)).
- **Per-peer DRR + per-flow CoDel:** Outgoing links schedule `DATA` using deficit round robin across authenticated incoming peers (plus local origin), then across flows within each peer, with CoDel active queue management per flow ([node/data_queue.go](internal/node/data_queue.go)). Opening more flows or spoofing source IDs cannot increase a peer's share.
- **UDP and TUN offloads (`UDP_SEGMENT`/`UDP_GRO` and `IFF_VNET_HDR`):** UDP workers batch datagrams (`recvmmsg`/`sendmmsg`), coalesce outbound bursts with `UDP_SEGMENT`, and split inbound `UDP_GRO` super-datagrams while lifting socket buffer floors without shrinking larger host settings; `tam0` negotiates `IFF_VNET_HDR` (`TUN_F_CSUM`/`TUN_F_TSO4`/`TUN_F_TSO6`/`TUN_F_TSO_ECN`) to split outbound TCP GSO into 1280-byte wire segments and coalesce inbound TCP segments into GRO superpackets after checksum validation, preserving the fixed 1280 MTU and falling back transparently when unsupported ([linuxio/udp_linux.go](internal/linuxio/udp_linux.go), [linuxio/tun_offload_linux.go](internal/linuxio/tun_offload_linux.go)).
- **LAN access via proxy rather than L3 routes:** Routing remote private subnets directly causes RFC 1918 collisions across home, office, and container networks. Proxying over `::2:1080` avoids subnet overlap and keeps kernel forwarding into private LAN ranges (RFC 1918, CGNAT, and IPv6 ULA) strictly disabled. Exit access is bounded by address class (globally routable public IPv4/IPv6 unicast), so if an exit host also shares a LAN with globally routable IPv6 (or public IPv4) neighbors, isolating those neighbors remains the responsibility of the host or LAN firewall.
- **16,384 stored port-interval budget (`DefaultViewStoredIntervals`):** Bounds atomic nftables batch sizes and kernel memory so old and new tables coexist during atomic replacement well inside a 96 MiB cgroup memory ceiling on 64-node rosters ([roster/types.go](internal/roster/types.go)).

## Verification Tools

The test, integration and fuzz targets run `make lint` first. For a focused run, use `go test` with a package path.

```sh
make test         # Unit & simulator tests
make test-debug   # Same under -tags tamdebug
make test-race    # Race detector in both standard and tamdebug builds
make lint         # Repository checks, go vet and Staticcheck in both builds
make integration  # Linux network-namespace integration suite (both builds, -race)
make fuzz-short   # Short fuzz smoke pass across wire, roster, ipcheck, envelope, join, proxy, and DNS parsers
make bench        # Codec, transport, and full bidirectional sim DATA benchmarks
make check-docs   # Local Markdown link, heading-anchor, and Git whitespace validation
make verify       # Pre-commit alias for test-race
```

Run `GOFLAGS=-v make integration` to see skipped tests and their reasons. The namespace harness reports IPv6 forwarding checks as skipped when the test namespace cannot enable forwarding. The remaining bridge and VPN client checks still run. Set `TAM_TEST_NAT_REKEY=1` to include the longer NAT recovery test that waits for the production rekey timer.

- **Reference vectors:** Independent Python/Go generators verify exact binary encodings and cryptographic transcripts in [testdata/vectors/](testdata/vectors/README.md) (wire frames, Noise IK, UDP/TCP envelopes, roster binary payloads, Argon2id/AEAD admin key, join messages, and Ed25519 LSAs).
- **Systemd upgrade testing:** Full VM/systemd service installation and upgrade flow lives in [tests/systemd/upgrade.sh](tests/systemd/upgrade.sh).
