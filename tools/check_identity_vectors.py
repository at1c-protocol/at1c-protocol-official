#!/usr/bin/env python3
"""Independent check of spec/test-vectors/identity-log-v1.json, identity-log-v1-batch2.json and identity-log-v1-duress.json
(spec/identity-log.md). For the duress file it also checks the trusted people's alarm-key proofs; the sealed notes
are checked by tools/check_duress_vectors.py.

Recomputes, without the SDK: every key ID, entry digest and the identity ID (own RFC 8785 JCS), and checks BOTH
halves of every signature (ML-DSA-65 and SLH-DSA-SHA2-192s) with the OpenSSL command line, under the right label.
It also proves the label is really applied: one signature must FAIL under a wrong label and with one byte changed.

    python3 tools/check_identity_vectors.py [spec/test-vectors/identity-log-v1.json]
    python3 tools/check_identity_vectors.py spec/test-vectors/identity-log-v1-batch2.json
    python3 tools/check_identity_vectors.py spec/test-vectors/identity-log-v1-duress.json

Needs OpenSSL 3.5 or later on PATH (SLH-DSA). If this OpenSSL lacks ML-DSA, the Python `cryptography` package is
used for that half instead, when present. Exit code 0 = every check passed; 1 = a check failed; 2 = could not check.
"""
import base64, hashlib, json, os, subprocess, sys, tempfile

OIDS = {"ml_dsa_65": "2.16.840.1.101.3.4.3.18", "slh_dsa_sha2_192s": "2.16.840.1.101.3.4.3.22"}
PUB_LEN = {"ml_dsa_65": 1952, "slh_dsa_sha2_192s": 48}
SIG_LEN = {"ml_dsa_65": 3309, "slh_dsa_sha2_192s": 16224}
MAX_SAFE_INT = 2**53 - 1


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jcs(v):
    """RFC 8785 for the value types the log uses. Floats are refused."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > MAX_SAFE_INT:
            raise ValueError("unsafe integer")
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in keys) + "}"
    raise ValueError("unsupported value type")


def sha256hex(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def without(d, field):
    return {k: v for k, v in d.items() if k != field}


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(enc))
    return b"\x06" + der_len(len(body)) + body


def spki_pem(alg, raw):
    """SubjectPublicKeyInfo for a raw ML-DSA / SLH-DSA public key (no algorithm parameters)."""
    algid = der_oid(OIDS[alg])
    algseq = b"\x30" + der_len(len(algid)) + algid
    bits = b"\x03" + der_len(len(raw) + 1) + b"\x00" + raw
    spki = b"\x30" + der_len(len(algseq) + len(bits)) + algseq + bits
    b64 = base64.b64encode(spki).decode()
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END PUBLIC KEY-----\n"


class OpenSSL:
    def __init__(self, tmp):
        self.tmp = tmp
        self.n = 0

    def verify(self, alg, pub, msg, sig, context):
        self.n += 1
        base = os.path.join(self.tmp, str(self.n))
        with open(base + ".pem", "w") as f:
            f.write(spki_pem(alg, pub))
        with open(base + ".msg", "wb") as f:
            f.write(msg)
        with open(base + ".sig", "wb") as f:
            f.write(sig)
        cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", base + ".pem", "-rawin", "-in", base + ".msg",
               "-sigfile", base + ".sig", "-pkeyopt", "hexcontext-string:" + context.hex()]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.returncode == 0 and "Signature Verified Successfully" in (r.stdout + r.stderr)

    def supports(self, alg):
        name = {"ml_dsa_65": "ML-DSA-65", "slh_dsa_sha2_192s": "SLH-DSA-SHA2-192s"}[alg]
        r = subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True)
        return r.returncode == 0 and name.lower() in r.stdout.lower()


class PycaMLDSA:
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
        self.mldsa = mldsa

    def verify(self, alg, pub, msg, sig, context):
        try:
            self.mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, msg, context)
            return True
        except Exception:
            return False


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "spec", "test-vectors", "identity-log-v1.json")
    d = json.load(open(path))
    log_ctx = d["log_context"].encode()
    wit_ctx = d["witness_context"].encode()
    fails = []

    def check(ok, what):
        if not ok:
            fails.append(what)

    with tempfile.TemporaryDirectory() as tmp:
        ossl = OpenSSL(tmp)
        backend = {}
        for alg in OIDS:
            if ossl.supports(alg):
                backend[alg] = ("openssl", ossl)
            elif alg == "ml_dsa_65":
                try:
                    backend[alg] = ("python cryptography", PycaMLDSA())
                except Exception:
                    pass
        missing = [a for a in OIDS if a not in backend]
        print("checkers: " + ", ".join(f"{a} via {backend[a][0]}" for a in backend) + (f"; MISSING: {', '.join(missing)}" if missing else ""))

        # 1. Key IDs and key sizes.
        pubs = {}
        for name, k in d["keys"].items():
            pub = k["public"]
            check(sorted(pub) == ["ml_dsa_65", "slh_dsa_sha2_192s"], f"key {name}: fields")
            for alg in OIDS:
                check(len(unb64u(pub[alg])) == PUB_LEN[alg], f"key {name}: {alg} length")
            kid = "k:" + sha256hex(jcs(pub))
            check(kid == k["key_id"], f"key {name}: key ID")
            pubs[kid] = pub

        # 2. Digests and the identity ID.
        create = d["entries"]["create"]
        check("at1c-id:" + sha256hex(jcs(without(create, "signatures"))) == d["identity_id"], "identity ID")
        ids = {d["identity_id"]}
        if "heir_identity_id" in d:  # batch 2: the heir's log starts at b_create, the heir's heir's at c_create
            check("at1c-id:" + sha256hex(jcs(without(d["entries"]["b_create"], "signatures"))) == d["heir_identity_id"], "heir identity ID")
            check("at1c-id:" + sha256hex(jcs(without(d["entries"]["c_create"], "signatures"))) == d["heir_line_identity_id"], "heir line identity ID")
            ids |= {d["heir_identity_id"], d["heir_line_identity_id"]}
        digests = {n: "sha256:" + sha256hex(jcs(without(e, "signatures"))) for n, e in d["entries"].items()}
        for n, e in d["entries"].items():
            if e["seq"] > 1:
                check(e["id"] in ids, f"entry {n}: id")
                parents = [m for m, x in d["entries"].items() if x["seq"] == e["seq"] - 1 and digests[m] == e["prev"]]
                check(len(parents) >= 1, f"entry {n}: prev points to a known entry")  # same content signed by two keys = same digest

        # Which public key signs. Keys carried in the entry body (spare, by; batch 2: guardian, claimant,
        # trusted_keys, professional_key) are taken from the body itself, so the body really names its signers.
        def body_keys(body):
            out = [body.get(f) for f in ("spare", "by", "guardian", "claimant", "professional_key")]
            out += body.get("trusted_keys") or []
            return [c for c in out if isinstance(c, dict)]

        def pub_for(kid, body):
            for cand in body_keys(body):
                if "k:" + sha256hex(jcs(cand)) == kid:
                    return cand
            return pubs.get(kid)

        # Batch 2: entries signed by several keys list the main signer first, then the co-signers in body order.
        for n, e in d["entries"].items():
            b = e.get("body", {})
            if e["type"] in ("guardian-start", "succeed", "recover"):
                main = [b["guardian"]] if e["type"] == "guardian-start" else [b["claimant"]] if e["type"] == "succeed" else []
                order = main + b["trusted_keys"] + ([b["professional_key"]] if "professional_key" in b else [])
                check([s["key"] for s in e["signatures"]] == ["k:" + sha256hex(jcs(k)) for k in order], f"entry {n}: signer order")
            if e["type"] == "stand-down":  # stage 3: a device first, then the trusted people in body order
                check([s["key"] for s in e["signatures"][1:]] == ["k:" + sha256hex(jcs(k)) for k in b["trusted_keys"]], f"entry {n}: signer order")

        # 3. Both signature halves of every entry and every witness statement.
        todo = []
        for n, e in d["entries"].items():
            msg = jcs(without(e, "signatures")).encode()
            for s in e["signatures"]:
                todo.append((f"entry {n}", s, msg, log_ctx, pub_for(s["key"], e.get("body", {}))))
        for n, st in d["statements"].items():
            msg = jcs(without(st, "signature")).encode()
            check(st["witness"] == d["witness_context"], f"statement {n}: label field")
            check(st["digest"] in digests.values(), f"statement {n}: names a known entry")
            todo.append((f"statement {n}", st["signature"], msg, wit_ctx, pubs.get(st["signature"]["key"])))
        # Stage 3: each trusted person's proof that the alarm key is theirs, for this identity only.
        for n, e in d["entries"].items():
            if e["type"] == "set-alarm-keys":
                for j, item in enumerate(e["body"]["keys"]):
                    tk = item["trusted_key"]
                    check(item["proof"]["key"] == "k:" + sha256hex(jcs(tk)), f"entry {n}: alarm key {j}: proof names its key")
                    check(len(unb64u(item["ml_kem_768"])) == 1184, f"entry {n}: alarm key {j}: ML-KEM-768 length")
                    msg = jcs({"id": e["id"], "ml_kem_768": item["ml_kem_768"]}).encode()
                    todo.append((f"entry {n}: alarm key {j} proof", item["proof"], msg, d["alarm_key_context"].encode(), tk))

        checked = {a: 0 for a in OIDS}
        for what, sig, msg, ctx, pub in todo:
            if pub is None:
                fails.append(f"{what}: unknown signing key")
                continue
            for alg in OIDS:
                raw = unb64u(sig[alg])
                check(len(raw) == SIG_LEN[alg], f"{what}: {alg} signature length")
                if alg in backend:
                    check(backend[alg][1].verify(alg, unb64u(pub[alg]), msg, raw, ctx), f"{what}: {alg} signature")
                    checked[alg] += 1

        # 4. The checker really applies the label and really reads the signature.
        what, sig, msg, ctx, pub = todo[1]
        for alg in backend:
            raw = unb64u(sig[alg])
            check(not backend[alg][1].verify(alg, unb64u(pub[alg]), msg, raw, b"AT1C/receipt/v3"), f"self-test {alg}: wrong label must fail")
            bad = bytearray(raw)
            bad[20] ^= 1
            check(not backend[alg][1].verify(alg, unb64u(pub[alg]), msg, bytes(bad), ctx), f"self-test {alg}: changed byte must fail")

    for f in fails:
        print("FAIL " + f)
    print(f"keys {len(d['keys'])}, entries {len(d['entries'])}, statements {len(d['statements'])}; "
          f"signature halves checked: " + ", ".join(f"{a} {checked[a]}" for a in OIDS) + f"; failures: {len(fails)}")
    if fails:
        sys.exit(1)
    if missing:
        print("INCOMPLETE: no checker for " + ", ".join(missing))
        sys.exit(2)


if __name__ == "__main__":
    main()
