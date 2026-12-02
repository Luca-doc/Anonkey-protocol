# Anonkey

Zero-Metadata Cryptographic Digital Signature CLI in Pure Python.

Anonkey is a minimalist, zero-dependency command-line tool designed for generating anonymous cryptographic identities and signing files. Built exclusively with Python's Standard Library (`>= 3.10`), it provides two standalone implementations:

- **`anonkey.py` (Classic ECC):** Uses **NIST P-256 (`secp256r1`)** elliptic curve arithmetic and **SHA3-256**.
- **`anonkey_pq.py` (Post-Quantum):** Implements **ML-DSA-44 (CRYSTALS-Dilithium2)** lattice-based cryptography over the polynomial ring $\mathbb{Z}_q[X]/(X^{256}+1)$ with **SHAKE-128/256** and **SHA3-256**.

---

## Core Design Principles

1. **Zero-Metadata by Design:** Unlike OpenPGP, Anonkey never asks for or embeds names, email addresses, comments, or creation timestamps. Your identity is strictly your cryptographic `Key-ID`.
2. **Signature-Only Architecture:** Intentionally built *only* for digital signatures (`keygen`, `sign`, `verify`). Omitting encryption/decryption minimizes the attack surface and prevents key-reuse vulnerabilities.
3. **100% Pure Python:** No C-extensions, no external wrappers, and zero `pip` dependencies. All finite-field arithmetic, point compression, polynomial rings, and rejection sampling are implemented from scratch.

---

## Cryptographic Specifications

### Classic Edition (`anonkey.py` — `ANK v1`)
- **Curve:** NIST P-256 (`secp256r1`)
- **Signature Scheme:** ECDSA with SHA3-256
- **Public Key Format:** 33-byte SEC1 compressed point (`0x02`/`0x03` + X coordinate)
- **Key-ID:** First 64 bits (16 hex characters) of `SHA3-256(compressed_public_key)`
- **Private Key Encryption:** `PBKDF2-HMAC-SHA256` (200,000 iterations) + `SHA3-256` stream cipher + `HMAC-SHA3-256` authentication tag

### Post-Quantum Edition (`anonkey_pq.py` — `ANPQ v1`)
- **Algorithm:** NIST FIPS 204 / ML-DSA-44 (Dilithium2 parameters: $q = 8380417$, $n = 256$, $k \times l = 4 \times 4$, $\eta = 2$, $\tau = 39$)
- **XOF & Hashing:** `SHAKE-128` for matrix expansion, `SHAKE-256` for sampling & challenge generation, `SHA3-256` for `Key-ID` and integrity checksums
- **Zero-Knowledge Security:** Implements full rejection sampling (`inf_norm(z) < GAMMA1 - BETA` and `HighBits` decomposition) so signatures leak no statistical information about the secret vectors $s_1, s_2$.

---

## Installation

No installation or external packages required. Just clone the repository:

```bash
git clone https://github.com<your-username>/anonkey.git
cd anonkey
```

---

## Usage

### 1. Classic ECC (`anonkey.py`)

**Generate a keypair:**
```bash
python anonkey.py keygen
# Outputs: anonkey_<key_id>.pub and anonkey_<key_id>.key (chmod 600)
```

**Sign a file:**
```bash
python anonkey.py sign -k anonkey_8f4a21c90e7b3d52.key -f document.pdf
```

**Verify a signature:**
```bash
python anonkey.py verify -k anonkey_8f4a21c90e7b3d52.pub -f document.pdf -s "<BASE64_SIGNATURE>"
```

---

### 2. Post-Quantum ML-DSA-44 (`anonkey_pq.py`)

**Generate a Post-Quantum keypair:**
```bash
python anonkey_pq.py keygen
# Outputs: anonkey_pq_<key_id>.pub and anonkey_pq_<key_id>.key (chmod 600)
```

**Sign a file:**
```bash
python anonkey_pq.py sign -k anonkey_pq_3a91c04e7b2d18f5.key -f document.pdf
```

**Verify a Post-Quantum signature:**
```bash
python anonkey_pq.py verify -k anonkey_pq_3a91c04e7b2d18f5.pub -f document.pdf -s "<BASE64_SIGNATURE>"
```

---

## Security Disclaimer

This project was engineered as a clean, transparent reference implementation of elliptic curve and lattice-based cryptography in pure Python. While it uses standard NIST parameters and `secrets` (CSPRNG), pure Python arithmetic is not constant-time. Do not use it in production environments exposed to local timing side-channel attacks.

---

## License

license.txt
