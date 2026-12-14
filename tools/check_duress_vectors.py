#!/usr/bin/env python3
"""Independent check of the sealed duress notes in spec/test-vectors/identity-log-v1-duress.json (spec/identity-log.md §12).

Without the SDK, for every sealed note: opens it with the trusted person's THROWAWAY alarm key (ML-KEM-768 from its
64-byte seed), derives the key with HKDF-SHA-256 and unlocks it with AES-256-GCM. Then it checks that the note is
exactly note_size bytes of RFC 8785 JCS, says what the file says it says, and carries a valid ML-DSA-65 signature
by the phone under the note label. Also checks that every sealed note has the same size, so "ok" and "alarm" cannot
be told apart by length, and that a note does not open for the wrong person or with one byte changed.

    python3 tools/check_duress_vectors.py [spec/test-vectors/identity-log-v1-duress.json]

Needs the Python `cryptography` package with ML-KEM (version 46 or later) for ML-KEM, HKDF and AES-GCM; the ML-DSA
signature is checked with OpenSSL 3.5 or later when it has ML-DSA, else with `cryptography`. The alarm-key proofs
and the log itself are checked by tools/check_identity_vectors.py.
Exit code 0 = every check passed; 1 = a check failed; 2 = could not check.
"""
import importlib.util, json, os, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("civ", os.path.join(here, "check_identity_vectors.py"))
civ = importlib.util.module_from_spec(spec)
spec.loader.exec_module(civ)
jcs, unb64u, sha256hex = civ.jcs, civ.unb64u, civ.sha256hex


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "spec", "test-vectors", "identity-log-v1-duress.json")
    d = json.load(open(path))
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
    except Exception as ex:
        print(f"INCOMPLETE: needs the Python cryptography package with ML-KEM ({ex})")
        sys.exit(2)

    fails = []

    def check(ok, what):
        if not ok:
            fails.append(what)

    ctx = d["note_context"]
    size = d["note_size"]
    phone = d["keys"]["phone"]
    sec = {a["trusted"]: mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(a["seed_THROWAWAY"])) for a in d["alarm_keys"].values()}
    for t, a in d["alarm_keys"].items():  # the public alarm key in the file is the one the seed gives
        from cryptography.hazmat.primitives import serialization
        raw = sec[a["trusted"]].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        check(raw == unb64u(a["ml_kem_768"]), f"alarm key {t}: public key matches its seed")

    def unseal(s, to):
        kem = unb64u(s["kem"])
        ss = sec[to].decapsulate(kem)
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=kem, info=f"{ctx}|{s['id']}|{s['to']}".encode()).derive(ss)
        aad = jcs({"sealed": ctx, "id": s["id"], "to": s["to"]}).encode()
        return AESGCM(key).decrypt(unb64u(s["nonce"]), unb64u(s["box"]), aad)

    with tempfile.TemporaryDirectory() as tmp:
        ossl = civ.OpenSSL(tmp)
        if ossl.supports("ml_dsa_65"):
            sigcheck, how = ossl, "openssl"
        else:
            sigcheck, how = civ.PycaMLDSA(), "python cryptography"
        print(f"checkers: ML-KEM-768, HKDF-SHA-256, AES-256-GCM via python cryptography; ml_dsa_65 via {how}")

        lengths = set()
        opened = 0
        for kind, n in d["notes"].items():
            for s in n["sealed"]:
                lengths.add(len(jcs(s)))
                check(sorted(s) == ["box", "id", "kem", "nonce", "sealed", "to"], f"note {kind} to {s['to']}: fields")
                check(s["id"] == d["identity_id"] and s["sealed"] == ctx, f"note {kind} to {s['to']}: id and label")
                try:
                    plain = unseal(s, s["to"])
                except Exception:
                    fails.append(f"note {kind} to {s['to']}: does not open")
                    continue
                opened += 1
                check(len(plain) == size, f"note {kind} to {s['to']}: size")
                note = json.loads(plain)
                check(jcs(note).encode() == plain, f"note {kind} to {s['to']}: canonical JCS")
                want = n["opened"]
                check(note["status"] == want["status"] and note["receipt_id"] == want["receipt_id"] and note["at"] == want["at"],
                      f"note {kind} to {s['to']}: contents")
                check(note["device"] == phone["key_id"] == note["signature"]["key"], f"note {kind} to {s['to']}: device")
                body = {k: v for k, v in note.items() if k != "signature"}
                check(sigcheck.verify("ml_dsa_65", unb64u(phone["public"]["ml_dsa_65"]), jcs(body).encode(),
                                      unb64u(note["signature"]["ml_dsa_65"]), ctx.encode()), f"note {kind} to {s['to']}: signature")
        check(len(lengths) == 1, "every sealed note has the same size")

        # Self-tests: the wrong person cannot open a note, and a changed byte stops it opening.
        s = d["notes"]["alarm"]["sealed"][0]
        other = [t for t in sec if t != s["to"]][0]
        try:
            unseal(s, other)
            fails.append("self-test: a note opened for the wrong person")
        except Exception:
            pass
        bad = dict(s)
        box = bytearray(unb64u(s["box"]))
        box[100] ^= 1
        bad["box"] = civ.base64.urlsafe_b64encode(bytes(box)).decode().rstrip("=")
        try:
            unseal(bad, s["to"])
            fails.append("self-test: a changed note still opened")
        except Exception:
            pass

    for f in fails:
        print("FAIL " + f)
    print(f"sealed notes {sum(len(n['sealed']) for n in d['notes'].values())}, opened {opened}, one size: {len(lengths) == 1}; failures: {len(fails)}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
