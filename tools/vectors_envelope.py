#!/usr/bin/env python3
"""Generate envelope records with libsodium and Python's HKDF-SHA256."""

import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import json
from pathlib import Path


def derive(secret, label):
    prk = hmac.digest(bytes(hashlib.sha256().digest_size), secret, "sha256")
    return hmac.digest(prk, b"tam/envelope/v1/" + label.encode() + b"\x01", "sha256")


def sealer(sodium):
    encrypt = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt
    encrypt.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong),
        ctypes.c_char_p, ctypes.c_ulonglong, ctypes.c_char_p, ctypes.c_ulonglong,
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
    ]
    encrypt.restype = ctypes.c_int

    def seal(key, nonce, body, aad=b""):
        result = ctypes.create_string_buffer(len(body) + 16)
        written = ctypes.c_ulonglong()
        status = encrypt(result, ctypes.byref(written), body, len(body), aad, len(aad), None, nonce, key)
        if status != 0 or written.value != len(result):
            raise RuntimeError("libsodium seal failed")
        return result.raw

    return seal


def mask_data(sodium, key, nonce, message):
    xor = sodium.crypto_stream_xchacha20_xor
    xor.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulonglong, ctypes.c_char_p, ctypes.c_char_p]
    xor.restype = ctypes.c_int
    header = message[:16]
    plaintext = bytes(18) + header
    masked = ctypes.create_string_buffer(len(plaintext))
    if xor(masked, plaintext, len(plaintext), nonce, key) != 0:
        raise RuntimeError("libsodium header mask failed")
    return nonce + masked.raw + message[len(header):]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", default=ctypes.util.find_library("sodium"))
    args = parser.parse_args()
    if not args.library:
        parser.error("libsodium is required")
    sodium = ctypes.CDLL(args.library)
    if sodium.sodium_init() < 0:
        raise RuntimeError("sodium_init failed")
    seal = sealer(sodium)
    root = Path(__file__).resolve().parents[1]
    link = json.loads((root / "testdata/vectors/link.json").read_text())
    secret = bytes(range(1, 33))
    result = {"secret": secret.hex(), "records": []}
    for i, case in enumerate(link["vectors"]):
        message = bytes.fromhex(case["hex"])
        pad_to = 0 if case["name"] == "data" else 160
        plain = len(message).to_bytes(2, "little") + message + bytes(max(0, pad_to - len(message)))
        for j, mode in enumerate(("udp", "tcp/dialer", "tcp/listener")):
            nonce = bytes(range(24 * (3 * i + j), 24 * (3 * i + j + 1)))
            if mode == "udp":
                record = nonce + seal(derive(secret, mode), nonce, plain)
            else:
                length = (len(plain) + 16).to_bytes(2, "little")
                header = nonce + seal(derive(secret, mode + "/length"), nonce, length)
                record = header + seal(derive(secret, mode + "/body"), nonce, plain, header)
            result["records"].append({
                "name": case["name"], "mode": mode, "pad_to": pad_to,
                "nonce": nonce.hex(), "message": message.hex(), "record": record.hex(),
            })
        if case["name"] == "data":
            nonce = bytes(range(216, 240))
            record = mask_data(sodium, derive(secret, "udp/header-mask"), nonce, message)
            result["records"].append({
                "name": "data", "mode": "udp/masked", "pad_to": 0,
                "nonce": nonce.hex(), "message": message.hex(), "record": record.hex(),
            })
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
