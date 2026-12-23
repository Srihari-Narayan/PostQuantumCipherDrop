#!/usr/bin/env python3
"""
PQCipherDrop.py — post-quantum file encryption / decryption + signing.

Encrypt, decrypt and verify files with cryptography that resists quantum
attack. Each file is sealed with a hybrid of post-quantum primitives:

    ML-KEM   (FIPS 203)  establishes a shared secret           [key encapsulation]
    HKDF-SHA-512         derives a 256-bit key from that secret [key derivation]
    AES-256-GCM          encrypts the file with that key        [the encryption]
    ML-DSA   (FIPS 204)  signs the result                       [authenticity]

Only AES touches the file bytes; ML-KEM makes the key, SHA-512 shapes it, and
ML-DSA proves who sealed it.

Commands
    keygen   generate an identity (ML-KEM + ML-DSA key pair) -> .key / .pub files
    encrypt  seal a file for a recipient, signed by you       -> .pqcdrop file
    decrypt  verify the signature, then decrypt a .pqcdrop file -> original file

Keys are just files you keep (.key = private, keep secret) or share (.pub).

Requires: pip install cryptography   (>= 46, ships native ML-KEM / ML-DSA)
Authorized / lawful use only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA512
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PQCDROP1"

# Algorithm registry: a security level fixes the KEM + signature pair.
KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
KEM_PUB = {"ML-KEM-768": mlkem.MLKEM768PublicKey, "ML-KEM-1024": mlkem.MLKEM1024PublicKey}
DSA = {"ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}
DSA_PUB = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}
LEVELS = {"standard": ("ML-KEM-768", "ML-DSA-65"),   # NIST level 3
          "high": ("ML-KEM-1024", "ML-DSA-87")}       # NIST level 5 (CNSA 2.0)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def fingerprint(kem_pub: bytes, dsa_pub: bytes) -> str:
    """Short SHA-512 fingerprint of an identity's public keys."""
    return hashlib.sha512(kem_pub + dsa_pub).hexdigest()[:16]


def derive_key(shared_secret: bytes) -> bytes:
    """HKDF-SHA-512: turn the ML-KEM shared secret into a 256-bit AES key."""
    return HKDF(algorithm=SHA512(), length=32, salt=None,
                info=b"cipherdrop v1 aes-256-gcm").derive(shared_secret)


# ── key files ────────────────────────────────────────────────────────────────
def cmd_keygen(args: argparse.Namespace) -> None:
    kem_alg, dsa_alg = LEVELS[args.level]
    kem_sk = KEM[kem_alg].generate()
    dsa_sk = DSA[dsa_alg].generate()
    kem_pub = kem_sk.public_key().public_bytes_raw()
    dsa_pub = dsa_sk.public_key().public_bytes_raw()
    fp = fingerprint(kem_pub, dsa_pub)

    priv = {"type": "PQCipherdrop-private", "alg": {"kem": kem_alg, "dsa": dsa_alg},
            "fingerprint": fp,
            "kem_seed": b64e(kem_sk.private_bytes_raw()),
            "dsa_seed": b64e(dsa_sk.private_bytes_raw())}
    pub = {"type": "PQCipherdrop-public", "alg": {"kem": kem_alg, "dsa": dsa_alg},
           "fingerprint": fp,
           "kem_pub": b64e(kem_pub), "dsa_pub": b64e(dsa_pub)}

    kpath, ppath = f"{args.name}.key", f"{args.name}.pub"
    with open(kpath, "w") as f:
        json.dump(priv, f, indent=2)
    os.chmod(kpath, 0o600)
    with open(ppath, "w") as f:
        json.dump(pub, f, indent=2)

    print(f"[+] identity '{args.name}'  ({kem_alg} + {dsa_alg})  fp={fp}")
    print(f"    private key : {kpath}   (keep secret)")
    print(f"    public  key : {ppath}   (share this)")


def load_public(path: str):
    d = json.load(open(path))
    if d.get("type") != "PQCipherdrop-public":
        sys.exit(f"[!] {path} is not a PQCipherdrop public key")
    kem_alg, dsa_alg = d["alg"]["kem"], d["alg"]["dsa"]
    return {
        "kem": KEM_PUB[kem_alg].from_public_bytes(b64d(d["kem_pub"])),
        "dsa": DSA_PUB[dsa_alg].from_public_bytes(b64d(d["dsa_pub"])),
        "alg": d["alg"], "fp": d["fingerprint"],
    }


def load_private(path: str):
    d = json.load(open(path))
    if d.get("type") != "PQCipherdrop-private":
        sys.exit(f"[!] {path} is not a PQCipherdrop private key")
    kem_alg, dsa_alg = d["alg"]["kem"], d["alg"]["dsa"]
    return {
        "kem": KEM[kem_alg].from_seed_bytes(b64d(d["kem_seed"])),
        "dsa": DSA[dsa_alg].from_seed_bytes(b64d(d["dsa_seed"])),
        "alg": d["alg"], "fp": d["fingerprint"],
    }


# ── container ────────────────────────────────────────────────────────────────
def signed_digest(kem_ct: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """SHA-512 over the whole sealed payload — this is what ML-DSA signs."""
    h = hashlib.sha512()
    h.update(MAGIC)
    h.update(kem_ct)
    h.update(nonce)
    h.update(ciphertext)
    return h.digest()


def write_pqcdrop(path: str, header: dict, ciphertext: bytes) -> None:
    hdr = json.dumps(header, separators=(",", ":")).encode()
    with open(path, "wb") as f:
        f.write(MAGIC)
        f.write(struct.pack(">I", len(hdr)))
        f.write(hdr)
        f.write(ciphertext)


def read_pqcdrop(path: str):
    with open(path, "rb") as f:
        data = f.read()
    if data[:len(MAGIC)] != MAGIC:
        sys.exit(f"[!] {path} is not a .PQCDROP file")
    off = len(MAGIC)
    (hlen,) = struct.unpack(">I", data[off:off + 4]); off += 4
    header = json.loads(data[off:off + hlen]); off += hlen
    ciphertext = data[off:]
    return header, ciphertext


# ── encrypt ──────────────────────────────────────────────────────────────────
def cmd_encrypt(args: argparse.Namespace) -> None:
    recipient = load_public(args.to)
    sender = load_private(args.sign)
    plaintext = open(args.infile, "rb").read()

    # 1. ML-KEM: encapsulate a shared secret to the recipient's public key.
    shared_secret, kem_ct = recipient["kem"].encapsulate()
    # 2. HKDF-SHA-512: derive the AES-256 key.
    key = derive_key(shared_secret)
    # 3. AES-256-GCM: encrypt the file.
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    # 4. ML-DSA: sign SHA-512(payload) with the sender's signing key.
    sig = sender["dsa"].sign(signed_digest(kem_ct, nonce, ciphertext))

    header = {
        "alg": recipient["alg"] | {"aead": "AES-256-GCM", "kdf": "HKDF-SHA-512"},
        "kem_ct": b64e(kem_ct), "nonce": b64e(nonce), "sig": b64e(sig),
        "sender_fp": sender["fp"], "recipient_fp": recipient["fp"],
    }
    write_pqcdrop(args.outfile, header, ciphertext)

    print(f"[+] sealed {args.infile} -> {args.outfile}  ({len(plaintext)} bytes)")
    print(f"    to recipient fp={recipient['fp']}, signed by fp={sender['fp']}")
    print(f"    {recipient['alg']['kem']} + {recipient['alg']['dsa']} + AES-256-GCM")


# ── decrypt ──────────────────────────────────────────────────────────────────
def cmd_decrypt(args: argparse.Namespace) -> None:
    me = load_private(args.key)
    sender = load_public(getattr(args, "from"))
    header, ciphertext = read_pqcdrop(args.infile)
    kem_ct, nonce, sig = b64d(header["kem_ct"]), b64d(header["nonce"]), b64d(header["sig"])

    # 1. ML-DSA: verify the signature FIRST (verify-then-decrypt).
    try:
        sender["dsa"].verify(sig, signed_digest(kem_ct, nonce, ciphertext))
    except InvalidSignature:
        sys.exit("[!] SIGNATURE INVALID — file is forged or tampered. Aborting.")

    # 2. ML-KEM: decapsulate the shared secret with my private key.
    shared_secret = me["kem"].decapsulate(kem_ct)
    # 3. HKDF-SHA-512 -> AES key; 4. AES-256-GCM decrypt (tag also authenticates).
    key = derive_key(shared_secret)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception:
        sys.exit("[!] DECRYPTION FAILED — wrong recipient key or corrupted file.")

    open(args.outfile, "wb").write(plaintext)
    print(f"[+] signature OK (sender fp={sender['fp']})")
    print(f"[+] decrypted {args.infile} -> {args.outfile}  ({len(plaintext)} bytes)")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Post-quantum file encryption, decryption and verification.")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="generate an identity (key pair)")
    g.add_argument("--name", required=True, help="basename for the .key/.pub files")
    g.add_argument("--level", choices=list(LEVELS), default="standard",
                   help="standard=ML-KEM-768/ML-DSA-65 (default), high=1024/87 (CNSA 2.0)")
    g.set_defaults(func=cmd_keygen)

    e = sub.add_parser("encrypt", help="seal + sign a file")
    e.add_argument("--in", dest="infile", required=True, help="file to encrypt")
    e.add_argument("--to", required=True, help="recipient's .pub key file")
    e.add_argument("--sign", required=True, help="your .key file (to sign with)")
    e.add_argument("--out", dest="outfile", required=True, help="output .cdrop file")
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt", help="verify + decrypt a .pqcdrop file")
    d.add_argument("--in", dest="infile", required=True, help=".pqcdrop file to open")
    d.add_argument("--key", required=True, help="your .key file (to decrypt with)")
    d.add_argument("--from", required=True, help="sender's .pub key file (to verify)")
    d.add_argument("--out", dest="outfile", required=True, help="output (recovered) file")
    d.set_defaults(func=cmd_decrypt)

    args = p.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())