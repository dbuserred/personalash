"""A software WebAuthn authenticator for tests: real attestation objects ("none" format) and real
assertions (ES256, EdDSA or RS256 signatures over authenticatorData and the client data hash), as a
browser's navigator.credentials.create/get would return them (PublicKeyCredential.toJSON())."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

UP, UV, BE, BS, AT = 0x01, 0x04, 0x08, 0x10, 0x40
AAGUID = bytes.fromhex("ea9b8d664d011d213ce4b6b48cb575d4")  # an example model ID


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Credential:
    def __init__(self, alg: str = "ES256", rp_id: str = "localhost", user_handle: bytes | None = None):
        self.alg, self.rp_id, self.user_handle = alg, rp_id, user_handle
        self.id = os.urandom(32)
        self.counter = 0
        if alg == "ES256":
            self.key = ec.generate_private_key(ec.SECP256R1())
        elif alg == "EdDSA":
            self.key = ed25519.Ed25519PrivateKey.generate()
        elif alg == "RS256":
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            raise ValueError(alg)

    def cose(self) -> bytes:
        pub = self.key.public_key()
        if self.alg == "ES256":
            n = pub.public_numbers()
            return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        if self.alg == "EdDSA":
            return cbor2.dumps({1: 1, 3: -8, -1: 6, -2: pub.public_bytes(Encoding.Raw, PublicFormat.Raw)})
        n = pub.public_numbers()
        return cbor2.dumps({1: 3, 3: -257, -1: n.n.to_bytes((n.n.bit_length() + 7) // 8, "big"),
                            -2: n.e.to_bytes(3, "big")})

    def sign(self, data: bytes) -> bytes:
        if self.alg == "ES256":
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        if self.alg == "EdDSA":
            return self.key.sign(data)
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def _client_data(kind: str, challenge: str, origin: str) -> bytes:
    return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()


def create(options: dict, origin: str, *, alg: str = "ES256", uv: bool = True, rp_id: str | None = None,
           counter: int = 0) -> tuple[Credential, dict]:
    """navigator.credentials.create(options) -> (the authenticator's credential, the JSON to send)."""
    rp_id = rp_id or options["rp"]["id"]
    cred = Credential(alg, rp_id, unb64u(options["user"]["id"]))
    cred.counter = counter
    flags = UP | AT | (UV if uv else 0)
    auth_data = (hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", counter)
                 + AAGUID + struct.pack(">H", len(cred.id)) + cred.id + cred.cose())
    att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
    cd = _client_data("webauthn.create", options["challenge"], origin)
    return cred, {"id": b64u(cred.id), "rawId": b64u(cred.id), "type": "public-key",
                  "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att), "transports": ["internal"]},
                  "clientExtensionResults": {}, "authenticatorAttachment": "platform"}


def get(cred: Credential, options: dict, origin: str, *, uv: bool = True, counter: int | None = None,
        rp_id: str | None = None, user_handle: bool = True) -> dict:
    """navigator.credentials.get(options) with this credential -> the JSON to send."""
    cred.counter = cred.counter + 1 if counter is None else counter
    rp_id = rp_id or options.get("rpId") or cred.rp_id
    flags = UP | (UV if uv else 0)
    auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", cred.counter)
    cd = _client_data("webauthn.get", options["challenge"], origin)
    sig = cred.sign(auth_data + hashlib.sha256(cd).digest())
    resp = {"clientDataJSON": b64u(cd), "authenticatorData": b64u(auth_data), "signature": b64u(sig)}
    if user_handle and cred.user_handle:
        resp["userHandle"] = b64u(cred.user_handle)
    return {"id": b64u(cred.id), "rawId": b64u(cred.id), "type": "public-key", "response": resp,
            "clientExtensionResults": {}, "authenticatorAttachment": "platform"}
