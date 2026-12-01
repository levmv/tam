#!/usr/bin/env python3
"""Generate the admin key vector using libargon2 and libsodium."""

import ctypes
import ctypes.util
import ipaddress
import json
import struct


argon = ctypes.CDLL(ctypes.util.find_library("argon2") or "libargon2.so.1")
sodium = ctypes.CDLL(ctypes.util.find_library("sodium") or "libsodium.so.23")
argon.argon2id_hash_raw.argtypes = [
    ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.c_size_t,
]
encrypt = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt
encrypt.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong),
    ctypes.c_char_p, ctypes.c_ulonglong, ctypes.c_char_p, ctypes.c_ulonglong,
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p,
]

secret = bytes(range(1, 33))
password = "Cafe\u0301 \u0441\u0435\u0442\u044c".encode("utf-8")
ipv4 = ipaddress.ip_network("10.22.31.0/24")
ipv6 = ipaddress.ip_network("fd00:abcd:789a::/48")
salt = bytes(range(0x50, 0x60))
nonce = bytes(range(0x70, 0x88))
memory, passes, lanes = 65536, 3, 4
header = b"TAMADMIN" + struct.pack("<4BIIB", 1, 1, 0x13, 1, memory, passes, lanes)
header += ipv4.network_address.packed + ipv6.network_address.packed + salt + nonce

key = ctypes.create_string_buffer(32)
if argon.argon2id_hash_raw(
    passes, memory, lanes, password, len(password), salt, len(salt), key, len(key)
) != 0:
    raise RuntimeError("Argon2id derivation failed")
if sodium.sodium_init() < 0:
    raise RuntimeError("libsodium initialization failed")
ciphertext = ctypes.create_string_buffer(48)
size = ctypes.c_ulonglong()
if encrypt(
    ciphertext, ctypes.byref(size), secret, len(secret), header, len(header), None, nonce, key
) != 0 or size.value != len(ciphertext):
    raise RuntimeError("XChaCha20-Poly1305 encryption failed")
print(json.dumps({
    "net_secret": secret.hex(),
    "password_utf8": password.hex(),
    "ipv4": str(ipv4),
    "ipv6": str(ipv6),
    "salt": salt.hex(),
    "nonce": nonce.hex(),
    "envelope": (header + ciphertext.raw).hex(),
}, indent=2))
