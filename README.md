# Post-Quantum CipherDrop

**Encrypt, decrypt, and verify files** using post-quantum cryptography —
designed to protect data against both today's computers and tomorrow's quantum
ones ("harvest-now, decrypt-later").

It comes in two forms that use the same crypto design:

- **Web app** — a single self-contained `PQCipherDrop-Website-JS-V1.html`. Open
  it in any browser; everything runs locally, nothing is uploaded.
- **Command-line tool** — `PQCipherDrop-Python-Script-V1.py`, for terminal use
  and scripting.

Each file is sealed with a hybrid of post-quantum and quantum-resistant
primitives:

| Primitive | Standard | Job |
|-----------|----------|-----|
| **ML-KEM** | FIPS 203 | Key encapsulation — establishes a shared secret |
| **HKDF-SHA-512** | — | Derives the 256-bit key from that secret |
| **AES-256-GCM** | FIPS 197 | Encrypts the file (confidentiality + integrity) |
| **ML-DSA** | FIPS 204 | Signs the result — proves who sealed it |

Only AES touches the file bytes. ML-KEM makes the key, SHA-512 shapes it, and
ML-DSA proves authenticity.

Both versions share the same model: an identity is just two files — a private
`.key` you keep secret and a public `.pub` you share. Sealed files use the
`.pqcdrop` extension.

---

## Web app (no install)

1. Download `PQCipherDrop-Website-JS-V1.html` and **open it in any modern
   browser** (double-click it, or host it — see GitHub Pages below). It works
   fully offline; no file or key ever leaves your machine.
2. **Generate keys** tab — type a name, pick a security level, click
   **Generate key pair**, then download `name.key` (keep secret) and
   `name.pub` (share with people who send you files).
3. **Encrypt** tab — choose the file, the recipient's `.pub`, and your own
   `.key` (to sign it), then download the resulting `.pqcdrop`.
4. **Decrypt** tab — choose the `.pqcdrop`, your `.key`, and the sender's
   `.pub`. The signature is verified first; if it checks out, the original file
   downloads.

> **Note:** the web app's `.pqcdrop` uses a browser-JSON layout that is **not
> byte-identical** to the Python tool's format, so files don't currently cross
> between the two versions. Pick one tool for a given exchange.

---

## Command-line tool (Python)

### Requirements

- Python 3.10+
- [`cryptography`](https://pypi.org/project/cryptography/) **>= 46** (ships
  native ML-KEM / ML-DSA)

```bash
pip install cryptography
```

### Usage

The script has three commands: `keygen`, `encrypt`, `decrypt`.

```bash
# 1. Each person generates an identity (an ML-KEM + ML-DSA key pair)
python PQCipherDrop-Python-Script-V1.py keygen --name alice
python PQCipherDrop-Python-Script-V1.py keygen --name bob

# 2. Bob encrypts a file for Alice, signed with Bob's key
python PQCipherDrop-Python-Script-V1.py encrypt \
    --in secret.txt --to alice.pub --sign bob.key --out secret.pqcdrop

# 3. Alice verifies it came from Bob, then decrypts it
python PQCipherDrop-Python-Script-V1.py decrypt \
    --in secret.pqcdrop --key alice.key --from bob.pub --out secret.txt
```

## Security levels

Both versions let you pick the parameter set (stored in the key files, so
`encrypt`/`decrypt` read it automatically):

- `standard` (default) — ML-KEM-768 + ML-DSA-65 (NIST Level 3)
- `high` — ML-KEM-1024 + ML-DSA-87 (NIST Level 5, NSA CNSA 2.0)

In the CLI: `keygen --level high`. In the web app: the **Security level**
dropdown on the Generate keys tab.

## How it works

```
encrypt:  ML-KEM encapsulate -> HKDF-SHA-512 -> AES-256-GCM encrypt -> ML-DSA sign
decrypt:  ML-DSA verify (first) -> ML-KEM decapsulate -> HKDF-SHA-512 -> AES-256-GCM decrypt
```

The signature is checked **before** the ciphertext is ever decrypted
(verify-then-decrypt), and it covers a SHA-512 digest of the whole sealed
payload, so a forged or tampered file is rejected up front.

A `.pqcdrop` file is a small header (algorithm IDs, KEM ciphertext, nonce,
signature) followed by the raw AES-GCM ciphertext.

## WARNING - Disclaimer

This is an educational / portfolio project, not an audited product. Notably:

- Private key files are **not** passphrase-protected yet — anyone with your
  `.key` file can decrypt and sign as you.
- The whole file is read into memory (no streaming for very large files).

Use for learning and on data you are authorized to handle. **Never commit your
`.key` files** — add `*.key` (and `*.pub`, `*.pqcdrop`) to `.gitignore`.
