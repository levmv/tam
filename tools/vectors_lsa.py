#!/usr/bin/env python3
"""Pack LSA bodies with struct and sign them with OpenSSL Ed25519."""

import hmac
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def main():
    secret = bytes(range(32))
    network = bytes(range(16))
    prk = hmac.digest(bytes(32), secret, "sha256")
    seed = hmac.digest(prk, b"tam/node/ed25519/v1\x01", "sha256")
    origin = 7
    cases = {
        "isolated": [],
        "neighbors": [(1, 1), (9, 65534), (254, 65535)],
        "full": [(i, i) for i in range(1, 255) if i != origin],
    }
    vectors = []
    with tempfile.TemporaryDirectory() as directory:
        private_key = Path(directory) / "ed25519.der"
        message = Path(directory) / "message"
        # PKCS#8 PrivateKeyInfo holding a raw Ed25519 seed.
        private_key.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed)
        public_der = openssl("pkey", "-inform", "DER", "-in", private_key, "-pubout", "-outform", "DER")
        public = public_der[-32:]
        for name, neighbors in cases.items():
            body = struct.pack("<BQ32sQQB", origin, 0x0102030405060708, bytes(range(32)), 3, 4, len(neighbors))
            body += b"".join(struct.pack("<BH", node_id, cost) for node_id, cost in neighbors)
            message.write_bytes(b"tam/lsa\0" + network + body)
            signature = openssl("pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", private_key, "-in", message)
            vectors.append({"name": name, "hex": (body + signature).hex()})
    print(json.dumps({
        "version": 1,
        "node_secret": secret.hex(),
        "net_id": network.hex(),
        "sign_public": public.hex(),
        "vectors": vectors,
    }, indent=2))


if __name__ == "__main__":
    main()
