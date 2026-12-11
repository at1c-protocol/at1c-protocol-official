#!/usr/bin/env python3
"""Independent check of spec/test-vectors/approval-modes-v1.json (spec/approval-modes.md).

For every vector, recomputes the signed bytes with its own RFC 8785 JCS and checks BOTH signature halves
(ML-DSA-65 and SLH-DSA-SHA2-192s) under the vector's label with the OpenSSL command line, without the SDK. A vector
is valid only if both halves verify (AND). Also checks each display text's SHA-256 against the signed display_digest.

    python3 tools/check_mode_vectors.py [spec/test-vectors/approval-modes-v1.json]

Needs OpenSSL 3.5 or later on PATH (SLH-DSA). If this OpenSSL lacks ML-DSA, the Python `cryptography` package is
used for that half. Exit code 0 = every check passed; 1 = a check failed; 2 = could not check.
"""
import hashlib, json, os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_identity_vectors import OIDS, OpenSSL, PycaMLDSA, jcs, unb64u  # same helpers as the identity log check


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "spec", "test-vectors", "approval-modes-v1.json")
    d = json.load(open(path))
    key = {"ml_dsa_65": unb64u(d["key"]["ml_dsa_65"]), "slh_dsa_sha2_192s": unb64u(d["key"]["slh_dsa_sha2_192s"])}
    fails, halves = [], 0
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
        if missing:
            print("cannot check: no verifier for " + ", ".join(missing) + " (needs OpenSSL 3.5+)")
            return 2
        for alg, (name, _) in backend.items():
            print(f"checker {alg}: {name}")
        for v in d["vectors"]:
            obj = v["object"]
            msg = jcs({k: x for k, x in obj.items() if k != "signature"}).encode("utf-8")
            ctx = v["label"].encode()
            ok = True
            for alg in OIDS:
                sig = unb64u(obj["signature"][alg])
                good = backend[alg][1].verify(alg, key[alg], msg, sig, ctx)
                halves += 1
                ok = ok and good
            if ok != (v["expect"] == "valid"):
                fails.append(f'{v["name"]}: expected {v["expect"]}, got {"valid" if ok else "invalid"}')
            if "display" in v:
                dig = "sha256:" + hashlib.sha256(v["display"].encode("utf-8")).hexdigest()
                if dig != obj.get("display_digest"):
                    fails.append(f'{v["name"]}: display_digest does not match the display text')
            if obj.get("algs") not in (None, ["ML-DSA-65", "SLH-DSA-SHA2-192s"]):
                fails.append(f'{v["name"]}: algs must name both methods')
    print(f'{len(d["vectors"])} vectors, {halves} signature halves checked, failures {len(fails)}')
    for f in fails:
        print("FAIL " + f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
