-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

import argparse, base64, hashlib, hmac, secrets, struct, sys
from getpass import getpass
from pathlib import Path

# Parametri NIST ML-DSA-44 (Dilithium2) & Anonkey PQ (ANPQ v1)
Q, N, K, L, ETA, TAU = 8380417, 256, 4, 4, 2, 39
GAMMA1, GAMMA2, BETA = 1 << 17, (8380417 - 1) // 88, 39 * 2
MAGIC = b"ANPQ"


# --- 1. ANELLO POLINOMIALE Z_q[X]/(X^256 + 1) ---
def p_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def p_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def p_mul(a: list[int], b: list[int]) -> list[int]:
    res = [0] * N
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                k = i + j
                res[k - N if k >= N else k] = (res[k - N if k >= N else k] + (-ai if k >= N else ai) * bj) % Q
    return res


def mat_mul(m: list[list[list[int]]], v: list[list[int]]) -> list[list[int]]:
    return [[sum(p_mul(a, b)[i] for a, b in zip(row, v)) % Q for i in range(N)] for row in m]


def inf_norm(vec: list[list[int]]) -> int:
    return max(abs((c % Q) - Q if (c % Q) > Q // 2 else (c % Q)) for p in vec for c in p)


# --- 2. CAMPIONAMENTO & DECOMPOSIZIONE (SHAKE-128 / SHAKE-256) ---
def expand_a(rho: bytes) -> list[list[list[int]]]:
    mat = []
    for i in range(K):
        row = []
        for j in range(L):
            st, c, p = hashlib.shake_128(rho + bytes([j, i])).digest(N * 4), [], 0
            while len(c) < N:
                v = int.from_bytes(st[p:p + 3], "little") & 0x7FFFFF
                p += 3
                if v < Q:
                    c.append(v)
            row.append(c)
        mat.append(row)
    return mat


def sample_eta(seed: bytes, cnt: int, off: int = 0) -> list[list[int]]:
    out = []
    for i in range(cnt):
        c = [ETA - (n % 5) for b in hashlib.shake_256(seed + struct.pack("<H", off + i)).digest(N)
             for n in (b & 15, b >> 4) if n < 15]
        out.append([x % Q for x in c[:N]])
    return out


def sample_y(seed: bytes, kappa: int) -> list[list[int]]:
    return [[(GAMMA1 - (int.from_bytes(st[j * 3:(j + 1) * 3], "little") & 0x3FFFF)) % Q for j in range(N)]
            for i in range(L) for st in [hashlib.shake_256(seed + struct.pack("<H", kappa + i)).digest(N * 3)]]


def sample_c(c_hash: bytes) -> list[int]:
    st = hashlib.shake_256(c_hash).digest(1024)
    signs, c, p = int.from_bytes(st[:8], "little"), [0] * N, 8
    for i in range(N - TAU, N):
        while (j := st[p]) > i:
            p += 1
        p += 1
        c[i], c[j] = c[j], (Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def high_bits(w: list[list[int]]) -> list[list[int]]:
    res = []
    for p in w:
        hp = []
        for c in p:
            r = c % Q
            r0 = r % (2 * GAMMA2)
            r0 = r0 - 2 * GAMMA2 if r0 > GAMMA2 else r0
            hp.append(0 if r - r0 == Q - 1 else (r - r0) // (2 * GAMMA2))
        res.append(hp)
    return res


# --- 3. PACKING, CIFRATURA & ARMOR ANONKEY ---
def pack_vec(v: list[list[int]]) -> bytes:
    return b"".join(c.to_bytes(3, "little") for p in v for c in p)


def unpack_vec(b: bytes, cnt: int) -> list[list[int]]:
    vals = [int.from_bytes(b[i:i + 3], "little") for i in range(0, len(b), 3)]
    return [vals[i * N:(i + 1) * N] for i in range(cnt)]


def _cipher(data: bytes, pwd: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt, 200_000, 64)
    enc = bytes(a ^ b for a, b in zip(data, hashlib.shake_256(dk[:32] + salt).digest(len(data))))
    return enc, hmac.new(dk[32:], salt + enc, hashlib.sha3_256).digest()


def to_armor(raw: bytes, kind: str, kid: str) -> str:
    chk = hashlib.sha3_256(raw).hexdigest()[:12].upper()
    b64 = base64.b64encode(raw).decode()
    wrapped = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN ANONKEY-PQ {kind}-----\nAlgo: ML-DSA-44\nKey-ID: {kid}\nSHA3-256: {chk}\n\n{wrapped}\n-----END ANONKEY-PQ {kind}-----\n"


def from_armor(text: str, kind: str) -> bytes:
    hdr, b64 = text.split(f"-----BEGIN ANONKEY-PQ {kind}-----\n")[1].split(f"\n-----END ANONKEY-PQ {kind}-----")[0].split("\n\n", 1)
    raw = base64.b64decode("".join(b64.splitlines()))
    chk = [l.split(": ")[1] for l in hdr.splitlines() if l.startswith("SHA3-256: ")][0]
    if not hmac.compare_digest(chk, hashlib.sha3_256(raw).hexdigest()[:12].upper()):
        raise ValueError("Checksum SHA3-256 non valido!")
    return raw


# --- 4. OPERAZIONI CORE (KEYGEN, SIGN, VERIFY) ---
def keygen(pwd: str) -> tuple[str, str, str]:
    exp = hashlib.shake_256(secrets.token_bytes(32)).digest(96)
    rho, rho_p, k_seed = exp[:32], exp[32:64], exp[64:]
    s1, s2 = sample_eta(rho_p, L, 0), sample_eta(rho_p, K, L)
    t = [p_add(a, e) for a, e in zip(mat_mul(expand_a(rho), s1), s2)]

    pub = MAGIC + b"\x01" + rho + pack_vec(t)
    kid = hashlib.sha3_256(pub).hexdigest()[:16].upper()
    salt = secrets.token_bytes(16)
    enc, tag = _cipher(rho + k_seed + pack_vec(t) + pack_vec(s1) + pack_vec(s2), pwd, salt)
    return to_armor(pub, "PUBLIC KEY", kid), to_armor(MAGIC + b"\x02" + salt + tag + enc, "PRIVATE KEY", kid), kid


def sign(priv_armor: str, pwd: str, msg: bytes) -> str:
    raw = from_armor(priv_armor, "PRIVATE KEY")
    if raw[:5] != MAGIC + b"\x02":
        raise ValueError("Chiave privata non valida")
    sec, tag = _cipher(raw[53:], pwd, raw[5:21])
    if not hmac.compare_digest(raw[21:53], tag):
        raise ValueError("Passphrase errata o chiave manomessa")

    rho, k_seed, vs = sec[:32], sec[32:64], K * N * 3
    t, s1, s2 = unpack_vec(sec[64:64 + vs], K), unpack_vec(sec[64 + vs:64 + 2 * vs], L), unpack_vec(sec[64 + 2 * vs:], K)
    A_mat = expand_a(rho)
    mu = hashlib.shake_256(hashlib.sha3_256(MAGIC + b"\x01" + rho + pack_vec(t)).digest() + msg).digest(64)
    rho_pp, kappa = hashlib.shake_256(k_seed + mu).digest(64), 0

    while True:
        y = sample_y(rho_pp, kappa)
        kappa += L
        w = mat_mul(A_mat, y)
        w1 = high_bits(w)
        c_hash = hashlib.shake_256(mu + bytes(x for p in w1 for x in p)).digest(32)
        c = sample_c(c_hash)
        z = [p_add(yi, p_mul(c, s1i)) for yi, s1i in zip(y, s1)]
        r0 = [p_sub(wi, p_mul(c, s2i)) for wi, s2i in zip(w, s2)]
        if inf_norm(z) < GAMMA1 - BETA and high_bits(r0) == w1:
            return base64.b64encode(c_hash + pack_vec(z)).decode()


def verify(pub_armor: str, msg: bytes, sig_b64: str) -> bool:
    raw = from_armor(pub_armor, "PUBLIC KEY")
    if raw[:5] != MAGIC + b"\x01":
        raise ValueError("Chiave pubblica non valida")
    rho, t, sig = raw[5:37], unpack_vec(raw[37:], K), base64.b64decode(sig_b64)
    if len(sig) != 32 + L * N * 3:
        return False
    c_hash, z = sig[:32], unpack_vec(sig[32:], L)
    if inf_norm(z) >= GAMMA1 - BETA:
        return False

    mu = hashlib.shake_256(hashlib.sha3_256(raw).digest() + msg).digest(64)
    c = sample_c(c_hash)
    w_p = [p_sub(az, p_mul(c, ti)) for az, ti in zip(mat_mul(expand_a(rho), z), t)]
    c_chk = hashlib.shake_256(mu + bytes(x for p in high_bits(w_p) for x in p)).digest(32)
    return hmac.compare_digest(c_hash, c_chk)


# --- 5. CLI ---
def main() -> None:
    ap = argparse.ArgumentParser(prog="anonkey-pq", description="Anonkey Post-Quantum (ML-DSA-44) CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen"); g.add_argument("-d", "--dir", type=Path, default=Path("."))
    s = sub.add_parser("sign"); s.add_argument("-k", "--key", type=Path, required=True); s.add_argument("-f", "--file", type=Path, required=True)
    v = sub.add_parser("verify"); v.add_argument("-k", "--key", type=Path, required=True); v.add_argument("-f", "--file", type=Path, required=True); v.add_argument("-s", "--sig", required=True)
    args = ap.parse_args()
    try:
        if args.cmd == "keygen":
            pub, priv, kid = keygen(getpass("Passphrase: "))
            args.dir.mkdir(parents=True, exist_ok=True)
            (args.dir / f"anonkey_pq_{kid.lower()}.pub").write_text(pub)
            (kp := args.dir / f"anonkey_pq_{kid.lower()}.key").write_text(priv)
            kp.chmod(0o600)
            print(f"[OK] Key-ID: {kid} -> salvate in {args.dir}/")
        elif args.cmd == "sign":
            print(sign(args.key.read_text(), getpass("Passphrase: "), args.file.read_bytes()))
        elif args.cmd == "verify":
            ok = verify(args.key.read_text(), args.file.read_bytes(), args.sig)
            print("VALIDA" if ok else "NON VALIDA")
            sys.exit(0 if ok else 1)
    except Exception as e:
        sys.exit(f"Errore: {e}")


if __name__ == "__main__":
    main()

-----BEGIN PGP SIGNATURE-----

wrsEARYKAG0FgmsQiksJEGk+RdxQv29tRRQAAAAAABwAIHNhbHRAbm90YXRp
b25zLm9wZW5wZ3Bqcy5vcmdidNl+50E+v/O2iHc21RXERiVNZ77YpTkVGLFJ
d6CndxYhBKvM1XApJFO5swRoPGk+RdxQv29tAAD2WwEA1sPl8Q9VUxi1qviq
uGjW2g8LtDCSAM50br7xhWCifoEA/0CAvjPaYBz9o9Rs/J3nTjHSubNOjrFi
GYwlLHCzhFML
=LW2Y
-----END PGP SIGNATURE-----
