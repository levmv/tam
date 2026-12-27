# Networking and Operations

This guide covers reverse-proxy WSS setup, mobile access, Linux networking integration, and day-2 administration and recovery. For basic usage and quick start, see [README.md](../README.md).

## WSS Behind Nginx or Caddy

The `wss` transport carries binary WebSocket frames over standard TLS behind an existing web server. The private Upgrade path is distributed only in encrypted views of peers allowed to dial that node, and is redacted from `tam network` and `tam node show`.

### 1. Create the Unix socket directory

On the listening server, create a directory owned by `tam` and readable by the web server's group (for example `www-data` for Nginx or `caddy` for Caddy):

```sh
sudo install -d -o tam -g www-data -m 2750 /var/lib/tam-wss
```

### 2. Configure the node in the roster

From an admin machine, set the local socket path and public WSS URL (use `--wss-url-file` to keep the private path out of shell history, or `--no-wss` to disable WSS later):

```sh
tam node set edge-1 \
  --wss-socket /var/lib/tam-wss/mesh.sock \
  --wss-url wss://relay.example.net/_m9f3
```

### 3. Configure the reverse proxy

Expose only the exact Upgrade path and disable access logging for it.

**Nginx:**

```nginx
location = /_m9f3 {
    access_log off;
    proxy_pass http://unix:/var/lib/tam-wss/mesh.sock;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    tcp_nodelay on;
    proxy_read_timeout 1h;
}
```

**Caddy:**

```caddyfile
relay.example.net {
    handle /_m9f3 {
        reverse_proxy unix//var/lib/tam-wss/mesh.sock
    }
    # Normal site configuration...
}
```

*(If site-level `log` is enabled in Caddy, exclude the WSS path from access logs.)*

**ALPN requirement:** `tam`'s WSS client offers only `http/1.1` in TLS ALPN and aborts before sending the HTTP Upgrade request if the server does not negotiate `http/1.1`. Standard Nginx and Caddy HTTPS listeners satisfy this even when HTTP/2 is enabled, provided `http/1.1` is not disabled on the TLS host. In Nginx, `proxy_http_version 1.1` controls only the backend connection to `tam`.

**Note on VPN boot/resume with WSS-only reachability:** WSS peers are dialed by hostname through system DNS. If full-tunnel VPN is enabled on a host whose only path to its exit relies on WSS, resolving that hostname through the VPN itself can stall on boot or wake. Keep at least one IP-based UDP/TCP path to a relay or exit when using full-tunnel VPN.

## Mobile Access (Trojan/WSS)

Phones and tablets do not join the L3 mesh directly; instead they connect via Trojan over WebSocket/TLS (`sing-box`) to a designated mesh **entry** node behind Nginx or Caddy. A single entry listener can host multiple profiles with independent internet exits and mesh permissions.

- **Internet traffic and external DNS** exit through each profile's selected `--exit` node. A single public VPS with `--exit` enabled can serve as both the mobile entry and its own internet exit (`--exit edge-1`), with no separate self-grant required; using another node as exit requires an ordinary `--exit` grant from the entry to that exit.
- **Internal mesh services (`--mesh`)** are opt-in per profile. Profiles with `--mesh` can reach the entry node's ordinary outbound `--tcp` grants (target servers see connections originating from the entry node's mesh address) and resolve `.tam` names and custom `tam dns` aliases for those nodes. Profiles without `--mesh` have no access to mesh TCP ports, `.tam` names, or custom `tam dns` aliases even if the entry node has outbound `--tcp` grants.

### Setup

1. Add a second reverse-proxy location on the entry node (for example `/_tam-mobile` -> `/var/lib/tam-wss/mobile.sock`, with `access_log off`).
2. Configure the entry listener, grant any internal TCP ports if needed, and create + export profiles (`umask 077` gives a newly created `phone.json` mode `0600`; when re-exporting after key rotation, write to a new file or run `chmod 600 phone.json` first because shell redirection keeps an existing file's permissions):

```sh
tam mobile entry set edge-1 \
  --wss-socket /var/lib/tam-wss/mobile.sock \
  --wss-url wss://entry.example.net/_tam-mobile

# Optional: allow profiles with --mesh on edge-1 to reach an internal web app on home
tam allow add edge-1 to home --tcp 443

# Full personal profile (internet exit + mesh TCP / .tam DNS)
tam mobile profile add phone --entry edge-1 --exit exit-1 --mesh

# Internet-only profile on the same entry (no mesh TCP or .tam DNS access)
tam mobile profile add guest --entry edge-1 --exit exit-2

(umask 077 && tam mobile profile export phone > phone.json)
```

Pass `--server-ip IP` to `mobile profile export` to connect directly to `IP` while still verifying TLS against the entry's hostname. Pass `--format uri` to print a standard `trojan://` WebSocket share URI instead of a `sing-box` JSON file (compatible with generic Trojan/Xray clients such as Streisand or Happ; note that a plain URI does not configure `tam`'s `.tam` DNS routing, so the client should use DoH or TCP DNS because `tam` drops non-entry UDP DNS). Treat exported profiles and URIs as secrets.

*(When upgrading an existing network to per-profile mobile rights, upgrade admin machines and mobile entry nodes before publishing edits; existing profiles from earlier rosters automatically keep their entry's exit and `--mesh` enabled. Nodes without a mobile entry do not need an immediate upgrade.)*

### Managing rights and revocation

- **Switch a profile's internet exit without re-exporting** (closes active internet streams through the previous exit once the entry applies the new roster, while keeping authorized `--mesh` streams open):
  ```sh
  tam mobile profile set phone --exit exit-2
  ```
- **Disable internet egress or mesh access on a profile** (`--no-exit` leaves a `--mesh` profile in mesh-only mode; disabling both `--no-exit` and `--no-mesh` pauses the profile until re-enabled):
  ```sh
  tam mobile profile set phone --no-exit
  tam mobile profile set phone --no-mesh
  ```
- **Revoke one device:** `tam mobile profile rm phone` closes active connections and rejects its password once the entry applies the new roster.
- **Remove the entry and all its profiles:** `tam mobile entry rm edge-1`.
- **Replace entry keys:** `tam node replace edge-1` rotates every mobile profile password on that entry while preserving each profile's exit and `--mesh` setting; re-export affected profiles.

### Mobile limitations

- Only TCP (IPv4 and public/mesh IPv6) and DNS-over-UDP are supported (the exported `sing-box` config rejects other UDP traffic and non-public non-mesh IPv6; re-export and re-import older profiles to enable public IPv6).
- LAN proxy access, service addresses (`::2`), and local applications running on the entry node itself are not accessible through the mobile proxy.
- Some third-party GUI wrappers around `sing-box` override the imported `dns` block by default; if `.tam` names fail while IP access works, ensure the client uses the profile's DNS configuration.

## Linux Networking Details

### DNS: `systemd-resolved` and Other Resolvers

Every `tam` node runs a local DNS listener on its own mesh address (`:53`). It answers `A`/`AAAA` and `SOA` for `.tam` (matching `<name>.tam`, `node-<id>.tam`, and subdomains), `PTR`/`SOA` for the network's mesh IPv4 `/24` and IPv6 `/48` reverse zones (`<name>.tam` for visible peers, authoritative `NXDOMAIN` for other mesh addresses), and exact custom aliases from `tam dns`, using only the node's own view (TTL 30s). Queries for `.tam` and mesh reverse zones are never forwarded externally, and remote mesh queries for them always receive `REFUSED`.

- **`systemd-resolved` stub mode (managed automatically):** `tam install` installs a polkit rule at `/etc/polkit-1/rules.d/50-tam-resolved.rules` ([source](../deploy/polkit/50-tam-resolved.rules)) scoped to the default `tam0` interface (custom `--interface` names require adjusting the polkit rule or managing DNS manually). Having `systemd-resolved` running is not enough by itself: `tam` enables automatic management only when `/etc/resolv.conf` lists `127.0.0.53` as its sole `nameserver`.
  - With VPN **off**, `tam` configures `~tam`, the mesh IPv4/IPv6 reverse zones, and visible custom service domains with `DefaultRoute=false` on `tam0`, leaving normal external DNS untouched.
  - With VPN **on**, `tam` adds `~.` on `tam0` to send external DNS through the selected exit and blocks direct UDP/TCP port 53 and 853 traffic bypassing `tam0`. Other explicit split-DNS zones (such as `~corp`) are preserved, though their servers may be unreachable if blocked by the VPN filter.
  - If `tam vpn on` exits with code `5`, VPN routing and kill-switch filters are active locally, but automatic `systemd-resolved` setup did not complete—check `tam vpn status`.
  - If `/etc/resolv.conf` does **not** point solely to `127.0.0.53`, `tam` enters `manual` DNS mode: `tam vpn on` can exit `0` without configuring or verifying system DNS. In that setup, `.tam` queries forwarded by `dnsmasq` keep working, while external DNS pointed at a LAN router will be blocked by the VPN filter unless you also route external DNS to `tam`'s mesh IP.
- **Disabling `systemd-resolved` integration (`--no-system-dns`):** Pass `--no-system-dns` to `tam daemon` when `tam` should not configure `systemd-resolved` even if `/etc/resolv.conf` points to `127.0.0.53`—for example on relay, exit, or mobile-entry servers that should not publish mesh aliases to local users, or on a secondary `tam` daemon running inside a separate network namespace while sharing the host's system D-Bus. `tam` still runs its own local DNS listener on its mesh address (`:53`), reports `system DNS: disabled`, and lets `tam vpn on` exit `0` without waiting for `systemd-resolved`. When automatic upstream DNS discovery is active (such as on an exit/LAN proxy node or with VPN off), `tam` may still read upstream servers from `systemd-resolved` unless `--proxy-dns` is also set.
- **`dnsmasq` or other local resolvers:** Configure conditional forwarding for `.tam` (and custom service domains) to your node's mesh IP, for example in `dnsmasq`:
  ```ini
  server=/tam/10.77.0.2
  ```
  If `tam` cannot auto-detect a direct IPv4 upstream for its own DNS/proxy forwarder (for instance because `/etc/resolv.conf` points to a local stub), pass `--proxy-dns IP[:PORT]` to `tam daemon` via a systemd override or `tam_args` in `/etc/conf.d/tam` on OpenRC.

### Kernel Parameters (`ip_forward`, `rp_filter`, IPv6)

- **IPv4 forwarding:** Set `net.ipv4.ip_forward = 1` on exit nodes and on hosts using `--bridge`. Apply `ip_forward` before finalizing other IPv4 sysctls because changing it can reset per-interface IPv4 settings.
- **IPv6 on `tam0` and `--exit-ipv6`:** IPv6 must remain enabled on `tam0` (used for mesh IPv6 and the internal `::2:1080` SOCKS5 service channel). External ISP IPv6 is not required on clients or IPv4-only exits; global IPv6 forwarding and physical-interface RA settings remain untouched unless you opt in to `--exit-ipv6` on an exit node. Before enabling `--exit-ipv6` on an exit node, set `net.ipv6.conf.all.forwarding = 1` on that host—if it receives its IPv6 default route via SLAAC Router Advertisements, also set `net.ipv6.conf.<wan>.accept_ra = 2` so Linux continues accepting RAs with forwarding enabled. Proxy and mobile IPv6 egress work on any `--exit` node without `--exit-ipv6` or `net.ipv6.conf.all.forwarding`.
- **Reverse path filtering (`rp_filter`):** `rp_filter = 1` (`strict`) drops transport replies arriving on a physical interface when an explicit `tam route` or VPN default makes the unmarked reverse lookup choose `tam0`. Set `rp_filter = 2` (`loose`) or `0` on affected physical interfaces (remember Linux enforces `max(all.rp_filter, <iface>.rp_filter)`).

### System Firewalls and nftables Coexistence

`tam` owns a dedicated nftables table (`inet tam_acl`), routing table (`17431`), and policy marks (`0x74616d` transport, `0x74616e00/0xffffff00` proxy, `0x74610005` DNS listener, conntrack auth marks `0x74610001` and `0x74610200/0xffff7f00`). Preflight checks reject conflicting foreign fwmarks or overlapping `ip rule` priorities rather than deleting foreign rules.

**Do not use a global `flush ruleset` on firewall reload.** Flushing the entire ruleset deletes `inet tam_acl`. Although `tam` watches netlink events, pauses `DATA`, and restores `tam_acl`, notifications arrive after deletion, leaving a brief unfiltered window. Configure `nftables.conf`, `firewalld`, or `ufw` to flush and replace only their own tables/chains while leaving `inet tam_acl` intact.

### `systemd-networkd` and NetworkManager

- **`systemd-networkd`:** By default, `systemd-networkd` deletes foreign routes and routing policy rules when reconfiguring links. Disable that behavior in `/etc/systemd/networkd.conf` (or a drop-in under `/etc/systemd/networkd.conf.d/`):
  ```ini
  [Network]
  ManageForeignRoutes=no
  ManageForeignRoutingPolicyRules=no
  ```
- **NetworkManager:** When full-tunnel VPN is enabled, `tam` reads active IPv4 leases from NetworkManager and adds narrow exceptions for unicast `DHCPv4 RENEW` packets to DHCP servers outside the connected LAN subnet. Connected LAN routes are copied into `tam`'s table with all protected prefixes (mesh + explicit routes) subtracted; routes behind a LAN gateway are not automatically bypassed.

### Early Boot Protection (`tam-boot-guard`)

`tam install` configures `tam-boot-guard` to run before network startup: [tam-boot-guard.service](../deploy/systemd/tam-boot-guard.service) (before `network-pre.target`) on systemd, or [tam-boot-guard](../deploy/openrc/tam-boot-guard) (in the `boot` runlevel, `before net`) on OpenRC. It installs fail-closed nftables guards for mesh prefixes, explicit routes, and saved VPN-on mode before physical interfaces come up.

The boot-guard service has a 5-second start timeout and does not block normal networking from starting on failure, preserving out-of-band SSH access. Already-installed nftables guards survive daemon crashes, whereas on a cold boot if `tam-boot-guard` fails or times out, direct internet egress is possible until protection is restored; check `tam status` and `journalctl -u tam-boot-guard.service` (or `/var/log/messages` on OpenRC).

### OpenRC (Alpine Linux)

On OpenRC hosts, `tam install` installs [tam](../deploy/openrc/tam), [tam-boot-guard](../deploy/openrc/tam-boot-guard), and `/etc/modules-load.d/tam.conf` (`tun`). Put local daemon overrides in `/etc/conf.d/tam` rather than editing `/etc/init.d/tam` so upgrades keep working; `tam-boot-guard` reads the same file to stay aligned on interface and state-directory flags:

```sh
# /etc/conf.d/tam
export GOMEMLIMIT=32MiB
tam_args="--bridge br-app=172.30.10.0/24"
```

Inspect service state and logs with `rc-service tam status` and `/var/log/messages`.

### Docker and Podman Bridges

To let containers reach mesh services (and exit routes configured on the host), enable `net.ipv4.ip_forward = 1`, add one `--bridge` flag per container subnet via `sudo systemctl edit tam.service`, and restart the daemon:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/tam daemon --bridge br-app=172.30.10.0/24
```

```sh
sudo systemctl restart tam.service
```

- **Identity and NAT:** Outbound container traffic to `tam0` is SNATed to the host's mesh IP (at nftables postrouting priority `90`, ahead of Docker/Podman's standard `srcnat` priority `100`). Containers inherit the host's mesh identity and outbound grants.
- **DNS inside containers:** Pass the host's mesh IP as container DNS (for example `docker run --dns 10.77.0.2 ...`). `tam` accepts port 53 from verified `--bridge` subnets.
- **Exposing container ports to the mesh only:** Docker and Podman bind `-p 8443:443` to `0.0.0.0` by default, which exposes the port on public interfaces outside `tam allow`. For mesh-only services, bind explicitly to the host's mesh IP (for example `-p 10.77.0.2:8443:443`) and grant mesh peers access to the published port (`tam allow add ... --tcp 8443`).
- **Subnet overlap:** A bridge subnet must not overlap any protected prefix (mesh or explicit `tam route`); if it overlaps, `tam` disables support for that bridge and reports an error in `tam status` rather than weakening prefix protection.

## Administration and Recovery

### Diagnosing a Connection

Start with `tam status` and check the `PATH` column (for example, `Direct` or `via relay-1`). It reads local state without sending probes. Checking or pinging a peer can wake an idle direct link and change the route.

```sh
tam status
tam check edge-1           # Test small and full-size packets and trace both directions
tam ping edge-1 --count 4  # Check latency and packet loss
```

When a relay path is available, tam can close idle direct links between non-relay peers. Idle end-to-end sessions also expire. A relay path or **Exit unconfirmed** in GNOME can therefore be normal after a quiet period. New traffic prompts tam to reconnect.

`tam network` and `tam node show edge-1` also probe peers for health reports. If a peer reports `Proxy failed`, run `tam status` on that host to identify the affected local, mesh or mobile listener. If the port is busy, tam retries automatically.

### Upgrading `tam`

Download or build the new binary and run its installer ([upgrade test](../tests/systemd/upgrade.sh)):

```sh
sudo ./tam install
```

`tam install` replaces `/usr/local/bin/tam`, installs missing systemd/polkit or OpenRC service files, accepts existing files whose contents already match, restarts the `tam` service, and waits for readiness. If an existing managed service, module, or polkit file differs from the version shipped in the new binary (whether locally customized or from an older release), `tam install` stops and prints its path instead of overwriting it.

### Multiple Admin Machines and Roster Conflicts

Copy the encrypted network key to another already-joined node:

```sh
# On existing admin machine
tam admin export > admin.key

# On the second admin machine
tam admin import < admin.key
```

If two admin machines publish edits while partitioned, the signed roster forms competing branches. `tam` never auto-merges conflicting branches. Inspect the differences and publish a merge revision covering all branch tips:

```sh
tam roster resolve
tam roster resolve --use <HASH> --expect <CONFLICT>
```

### Replacing a Node's Keys

When reinstalling, migrating, or recovering from a VM snapshot rollback or corrupted local roster:

1. On the target host, stop `tam.service` and move or clear `/var/lib/tam` so you start from a **new, empty** state directory. (On an existing directory, `tam join` reuses the saved key in `join.prepare` on a joined node and refuses to run when `node.secret` or `pins.json` is present on an initialized node.)
2. Run `sudo tam join` (or `sudo tam join --prepare`) on the target host to generate fresh keys and a new request.
3. From a **different** admin machine, approve the replacement:
   ```sh
   tam node replace edge-1 --addr 203.0.113.10
   ```
4. Wait for `tam join` on the target host to apply the roster and exit, then run `sudo tam install` on that host to transfer ownership of the fresh `/var/lib/tam` directory to the `tam` service user and start `tam.service`.

`node replace` keeps the node's `NodeID`, mesh addresses, group memberships, access rules, and DNS aliases while revoking the old keys and dropping old sessions. (To start clean with no inherited rules, use `tam node rm` followed by `tam invite`.)

**When replacing an exit node:** client VPN/proxy exit selections and explicit `tam route` bindings are pinned to the exit's previous key, not just its name. After replacing an exit, clients must re-select it (`tam exit use` or `tam vpn on --exit`) and re-bind any explicit routes (`tam route set PREFIX via EXIT`).

### Out-of-Band Roster Transfer Over SSH

When a node's daemon is running but cannot reach the mesh due to stale endpoints or rotated envelope secrets, transfer the signed roster and history bundle over plain SSH—no admin key is required on either side:

```sh
tam roster export | ssh edge-2 sudo -n tam roster import
```

`roster import` talks to the running daemon and applies the exact same signature, network identity, history, and conflict verification as peer-to-peer roster sync while keeping the node's local key and boot epoch intact.

### Rotating Endpoint Envelope Secrets

UDP and TCP listeners use per-endpoint obfuscation secrets independent of node keys. Find exact endpoint names (`udp4`, `udp6`, `tcp4`, `tcp6`) with `tam node show NODE`, then rotate:

```sh
tam node rotate-envelope edge-1 udp4
```

The previous secret remains accepted for a 10-minute overlap window while peers receive the new roster.

### Backups and Recovery Matrix

Minimum administrator backup:
1. Encrypted network key (`tam admin export > admin.key`), with its password stored separately.
2. Consistent roster archive (`tam roster export > roster.bundle`), which includes full signed history and the encrypted admin source.

Node secrets (`/var/lib/tam/node.secret` or `join.prepare`) and local explicit routes belong to individual machines and are intentionally excluded from network exports. Never reuse the same live node identity on two machines simultaneously.

Commands that talk to the control socket (`tam roster import`, `tam vpn off`) require a running `tam daemon`. If the installed roster body or saved VPN state file is corrupted, `tam daemon` may exit at startup before opening `/run/tam/control.sock`; recover those cases offline as shown below.

| Failure Scenario | Supported Recovery |
|---|---|
| Host reinstall, lost `node.secret`/`join.prepare`, or VM rolled back to an older snapshot | Follow [Replacing a Node's Keys](#replacing-a-nodes-keys) starting from a new empty `/var/lib/tam` and finishing with `sudo tam install` |
| Daemon running, mesh unreachable due to stale endpoints or secrets | Transfer a signed bundle over SSH: `tam roster export \| ssh host sudo -n tam roster import` |
| Daemon fails to start due to corrupted local roster body | Follow [Replacing a Node's Keys](#replacing-a-nodes-keys) starting from a new empty `/var/lib/tam` and finishing with `sudo tam install` |
| Lost one admin machine | Import `admin.key` on another joined node (`tam admin import`) and sync the latest roster |
| Lost all copies of `admin.key` (or its password) | Existing mesh policy continues operating, but no new revisions can be signed; initialize a new network |
| Corrupted VPN state or daemon crash while VPN is on | Existing nftables guards survive daemon crashes (note: on a cold boot where `tam-boot-guard` failed, direct egress is possible until restored). Check `sudo journalctl -u tam.service -b`; if the daemon cannot start due to corrupt VPN state, stop `tam.service` and restore a valid copy of `/var/lib/tam/vpn` for this machine before starting it (note: deleting `/var/lib/tam/vpn` is treated as VPN **off** on startup and removes direct-egress blocking) |
