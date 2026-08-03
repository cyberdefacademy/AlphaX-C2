"""Crypto primitives: Argon2id KDF, AES-256-GCM envelope, JWT.

The AES key is derived from the operator-supplied startup seed with Argon2id
(shared with the Python implant through its config file — protect that file).
The JWT secret is derived from the same seed with SHA-256.
"""
import base64
import hashlib
import json
import os
import time

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

KEY_LEN = 32
NONCE_LEN = 12

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def derive_master_key(seed: str, salt: bytes) -> bytes:
    """Argon2id(seed, salt) -> 32-byte AES-256 key."""
    # cryptography>=50 renamed the Argon2 params (memory_cost/iterations/lanes);
    # fall back to the legacy names on older releases.
    kwargs = dict(salt=salt, length=KEY_LEN, memory_cost=65536,
                  iterations=3, lanes=1)
    try:
        kdf = Argon2id(**kwargs)
    except TypeError:
        kdf = Argon2id(salt=salt, length=KEY_LEN, m_cost=65536,
                      t_cost=3, parallelism=1)
    return kdf.derive(seed.encode())

def derive_jwt_secret(seed: str) -> str:
    return hashlib.sha256(("alphax-jwt:" + seed).encode()).hexdigest()

def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple:
    nonce = os.urandom(NONCE_LEN)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)

def decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(nonce, ct, aad)

def pack(key: bytes, obj, aad: bytes = b"") -> dict:
    """JSON -> {nonce, ct} AES-256-GCM envelope."""
    data = json.dumps(obj, separators=(",", ":")).encode()
    nonce, ct = encrypt(key, data, aad)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}

def unpack(key: bytes, env: dict, aad: bytes = b""):
    """{nonce, ct} AES-256-GCM envelope -> JSON object."""
    return json.loads(decrypt(key, b64d(env["nonce"]), b64d(env["ct"]), aad))

def make_jwt(secret: str, sub: str, ttl: int = 120) -> str:
    now = int(time.time())
    return jwt.encode(
        {"sub": sub, "iat": now, "exp": now + ttl, "iss": "alphax"},
        secret, algorithm="HS256",
    )

def verify_jwt(secret: str, token: str, expected_sub=None) -> dict:
    claims = jwt.decode(token, secret, algorithms=["HS256"], issuer="alphax")
    if expected_sub and claims.get("sub") != expected_sub:
        raise ValueError("token subject mismatch")
    return claims
