"""Generate public roster payload vectors independently of the Go codecs.

Run from the repository root: python3 tools/vectors_roster_payload.py
Keys are arbitrary public test bytes; these vectors do not test cryptography.
"""

import base64
import hashlib
import ipaddress
import json
import struct


def u8(n):
    return struct.pack("<B", n)


def u16(n):
    return struct.pack("<H", n)


def sequence(start):
    return bytes((start + i) % 256 for i in range(32))


def text(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def label(s):
    b = s.encode("ascii")
    return u8(len(b)) + b


def collection(items, encode, small=False):
    return (u8 if small else u16)(len(items)) + b"".join(map(encode, items))


def address(s):
    if s.startswith("["):
        host, port = s[1:].split("]:")
    else:
        host, port = s.split(":")
    ip = ipaddress.ip_address(host)
    return u8(ip.version) + ip.packed + u16(int(port))


def endpoint(e, listen):
    b = label(e["name"]) + u8(2)
    if listen:
        b += address(e["listen"])
    return b + collection(e["addresses"], address, small=True)


def identity(n):
    return u8(n["node_id"]) + raw_keys[n["node_id"]][0] + raw_keys[n["node_id"]][1]


def ref(n):
    return u8(n["node_id"]) + raw_keys[n["node_id"]][0]


def local(n):
    f = n["functions"]
    flags = f["relay"] + 2 * f["exit"] + 4 * f["lan"]
    return (identity(n["identity"]) + label(n["name"]) + u8(flags)
            + collection(n["endpoints"], lambda e: endpoint(e, True), small=True))


def relay_selection(selection):
    mode = selection["mode"]
    return u8(mode) + (collection(selection["nodes"], ref) if mode == 2 else b"")


raw_keys = {1: (sequence(17), sequence(49)), 254: (sequence(81), sequence(113))}
identities = {i: {"node_id": i, "dh_pub": text(k[0]), "sign_pub": text(k[1])}
              for i, k in raw_keys.items()}
refs = {i: {"node_id": i, "dh_pub": text(k[0])} for i, k in raw_keys.items()}
net_public, admin_public = sequence(145), sequence(177)
net_id = hashlib.sha256(b"tam/netid\x00" + net_public).digest()[:16]
service = {"net_id": text(net_id), "net_public": text(net_public),
           "admin_public": text(admin_public), "ipv4": "10.77.0.0/24",
           "ipv6": "fd01:2345:6789::/48", "members": [
               {"node_id": i, "dh_hash": text(hashlib.sha256(k[0]).digest()),
                "sign_hash": text(hashlib.sha256(k[1]).digest())} for i, k in raw_keys.items()]}
service_bytes = (b"tms\x00" + net_id + net_public + admin_public
                 + ipaddress.ip_address("10.77.0.0").packed
                 + ipaddress.ip_address("fd01:2345:6789::").packed
                 + collection(list(raw_keys), lambda i: u8(i)
                              + hashlib.sha256(raw_keys[i][0]).digest()
                              + hashlib.sha256(raw_keys[i][1]).digest()))

nodes = [
    {"identity": identities[1], "name": "alpha", "functions": {"relay": True, "exit": True, "lan": True},
     "endpoints": [
         {"name": "udp4", "profile": "udp", "listen": "0.0.0.0:1234", "addresses": ["192.0.2.1:1234"]},
         {"name": "udp6", "profile": "udp", "listen": "[::]:65535", "addresses": ["[2001:db8::1]:65535"]}],
     "connect_relays": {"mode": 1, "nodes": []}},
    {"identity": identities[254], "name": "omega", "functions": {"relay": True, "exit": False, "lan": False},
     "endpoints": [
         {"name": "udp6", "profile": "udp", "listen": "[::]:443", "addresses": ["[2001:db8::fe]:443"]}],
     "connect_relays": {"mode": 2, "nodes": [refs[1]]}}
]
rights = {"tcp": [[1, 1], [3, 65535]], "udp": [[53, 53]], "echo": True, "exit": True, "lan": True}
udp_only = {"tcp": [], "udp": [[53, 53]], "echo": False, "exit": False, "lan": False}
selectors = [{"kind": "group", "group": "friends"}, {"kind": "members"}, {"kind": "node", "node": refs[1]}]
source = {"payload_version": 4, "nodes": nodes,
          "groups": [{"name": "friends", "members": list(refs.values())}], "rules": [
              {"source": selectors[0], "destination": selectors[1], "rights": rights},
              {"source": selectors[1], "destination": {"kind": "node", "node": refs[254]}, "rights": rights},
              {"source": selectors[2], "destination": selectors[1], "rights": udp_only}]}
# Dictionary IDs and rule references are specified directly, without an interner.
port_sets = [[[1, 1], [3, 65535]], [[53, 53]]]
ports_bytes = collection(port_sets, lambda ps: collection(ps, lambda p: u16(p[0]) + u16(p[1])))
source_dictionary = ports_bytes + u16(2) + u16(1) + u16(2) + u8(7) + u16(0) + u16(2) + u8(0)
source_bytes = (b"tmas" + u16(4) + collection(nodes, lambda n: local(n) + relay_selection(n["connect_relays"]))
                + u16(1) + label("friends") + collection(list(refs.values()), ref) + source_dictionary
                + u16(3) + u8(0) + label("friends") + u8(1) + u16(1)
                + u8(1) + u8(2) + ref(refs[254]) + u16(1)
                + u8(2) + ref(refs[1]) + u8(1) + u16(2)
                + u8(0) * 3)  # Mobile entries, mobile clients, DNS aliases.

own = {k: v for k, v in nodes[0].items() if k != "connect_relays"}
dial = [{k: v for k, v in nodes[1]["endpoints"][0].items() if k != "listen"}]
authors = bytearray(32)
authors[0], authors[31] = 2, 64
view = {"payload_version": 1, "self": own, "peers": [{"identity": identities[254], "relay": True}],
        "inbound": [{"node": refs[254], "rights": rights}], "outbound": [{"node": refs[254], "rights": rights}],
        "admissions": [{"node": refs[254], "profiles": ["tcp", "udp", "wss"]}],
        "background": [refs[254]], "names": [{"node_id": 1, "name": "alpha"}, {"node_id": 254, "name": "omega"}],
        "dial": [{"node": refs[254], "endpoints": dial}], "lsa_authors": base64.b64encode(bytes([1, 254])).decode(),
        "lsa_grants": [{"recipient": refs[254], "authors": base64.b64encode(bytes([1, 254])).decode()}], "modules": [{"section_type": 2, "payload_version": 7}]}
view_bytes = (b"tmnv" + u16(1) + local(own) + ports_bytes + u16(1) + u16(1) + u16(2) + u8(7)
              + u16(1) + identity(identities[254]) + u8(15) + label("omega")
              + collection(dial, lambda e: endpoint(e, False), small=True)
              + u16(1) + u16(1) + u8(7) + bytes(authors) + bytes(authors) + u8(1) + u8(2) + u16(7))

print(json.dumps({"service": service, "source": source, "view": view,
                  "service_hex": service_bytes.hex(), "source_hex": source_bytes.hex(),
                  "view_hex": view_bytes.hex()}, indent=2))
