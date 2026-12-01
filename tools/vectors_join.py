#!/usr/bin/env python3
"""Generate join fixtures with Python struct, HKDF-SHA256 and libsodium."""

import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import ipaddress
import json
import struct


sodium = ctypes.CDLL(ctypes.util.find_library("sodium") or "libsodium.so.23")
if sodium.sodium_init() < 0:
    raise RuntimeError("libsodium initialization failed")
sodium.crypto_sign_seed_keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
sodium.crypto_scalarmult_curve25519_base.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
sodium.crypto_sign_detached.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulonglong, ctypes.c_void_p,
]


def derive(secret, label):
    prk = hmac.digest(bytes(32), secret, "sha256")
    return hmac.digest(prk, label + b"\x01", "sha256")


def signing_keys(secret, label):
    public, private = ctypes.create_string_buffer(32), ctypes.create_string_buffer(64)
    if sodium.crypto_sign_seed_keypair(public, private, derive(secret, label)) != 0:
        raise RuntimeError("key derivation failed")
    return public.raw, private


def dh_public(secret):
    key = ctypes.create_string_buffer(32)
    if sodium.crypto_scalarmult_curve25519_base(key, derive(secret, b"tam/node/x25519/v1")) != 0:
        raise RuntimeError("key derivation failed")
    return key.raw


def sign(data, key):
    signature = ctypes.create_string_buffer(64)
    if sodium.crypto_sign_detached(signature, None, data, len(data), key) != 0:
        raise RuntimeError("signing failed")
    return signature.raw


def encode(prefix, data):
    return prefix + base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


node_secret = bytes(range(1, 33))
peer_secret = bytes(range(33, 65))
net_secret = bytes(range(65, 97))
request_id = bytes(range(16))
node_pub, node_sign = signing_keys(node_secret, b"tam/node/ed25519/v1")
net_pub, net_sign = signing_keys(net_secret, b"tam/net/ed25519/v1")
net_id = hashlib.sha256(b"tam/netid\x00" + net_pub).digest()[:16]
request_body = struct.pack("<H16s32s32s", 1, request_id, dh_public(node_secret), node_pub)
request = request_body + sign(b"tam/join-request\x00" + request_body, node_sign)
request_hash = hashlib.sha256(request).digest()
addresses = [("192.0.2.20", 50123), ("2001:db8::20", 50124)]
extended_body = request_body
for addr, port in addresses:
    ip = ipaddress.ip_address(addr)
    extended_body += bytes([ip.version]) + ip.packed + struct.pack("<H", port)
extended_request = extended_body + sign(b"tam/join-request\x00" + extended_body, node_sign)
anchor_hash = bytes(range(160, 192))
vectors = []
for mode, addr in [(1, "192.0.2.20"), (2, "2001:db8::20")]:
    ip = ipaddress.ip_address(addr)
    bootstrap = struct.pack("<B32sBBBH", 1, dh_public(peer_secret), mode, 1, ip.version, 50123)
    bootstrap += ip.packed
    body = struct.pack("<H32s32sBQ32sH", 1, request_hash, net_pub, 2, 8, anchor_hash, len(bootstrap))
    body += bootstrap
    invite = body + sign(b"tam/invite\x00" + net_id + body, net_sign)
    vectors.append({
        "address": addr,
        "invite": encode("tam-invite-", invite),
    })

print(json.dumps({
    "node_secret": node_secret.hex(),
    "peer_secret": peer_secret.hex(),
    "net_secret": net_secret.hex(),
    "request_id": request_id.hex(),
    "request": encode("tam-request-", request),
    "request_hash": request_hash.hex(),
    "request_with_addresses": encode("tam-request-", extended_request),
    "request_addresses": [f"{addresses[0][0]}:{addresses[0][1]}", f"[{addresses[1][0]}]:{addresses[1][1]}"],
    "anchor_hash": anchor_hash.hex(),
    "vectors": vectors,
}, indent=2))
