#!/usr/bin/env python3
"""Independent check of spec/test-vectors/key-card-v1.json (spec/key-card.md), without the SDK.

Recomputes every key ID and checks all three signatures on every card under the right labels; each must also FAIL
under a wrong label. Then answers every scenario from the written rules.

    python3 tools/check_key_card_vectors.py

Needs OpenSSL 3.5 or later (SLH-DSA). Exit code 0 = every check passed; 1 = a check failed; 2 = could not check all.
"""
import hashlib, json, os, sys, tempfile
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_identity_vectors import OIDS, OpenSSL, PycaMLDSA, jcs, sha256hex, unb64u, without  # noqa: E402

CARD, ACCEPT = b"AT1C/key-card/v1", b"AT1C/key-card-accept/v1"
when = lambda t: datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ")
home_id = lambda c: "k:" + sha256hex(jcs(c["home"]))
key_id = lambda c: "m:" + hashlib.sha256(unb64u(c["key"]["public_key"])).hexdigest()


def main():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "spec", "test-vectors", "key-card-v1.json")
    d = json.load(open(sys.argv[1] if len(sys.argv) > 1 else path))
    fails, n, missing = [], 0, []

    def check(ok, what):
        nonlocal n
        n += 1
        if not ok:
            fails.append(what)

    with tempfile.TemporaryDirectory() as tmp:
        ossl, backend = OpenSSL(tmp), {}
        for alg in OIDS:
            if ossl.supports(alg):
                backend[alg] = ossl
            elif alg == "ml_dsa_65":
                try:
                    backend[alg] = PycaMLDSA()
                except Exception:
                    pass
        missing = [a for a in OIDS if a not in backend]
        for name, c in d["cards"].items():
            msg = jcs(without(c, "signatures")).encode()
            check(c["card"].encode() == CARD, f"{name}: label")
            check(home_id(c) in d["homes"].values() and c["signatures"]["home"]["key"] == home_id(c), f"{name}: home key ID")
            check(key_id(c) in d["keys"].values(), f"{name}: everyday key ID")
            for alg in backend:
                pub, sig = unb64u(c["home"][alg]), unb64u(c["signatures"]["home"][alg])
                check(backend[alg].verify(alg, pub, msg, sig, CARD), f"{name}: home {alg}")
                check(not backend[alg].verify(alg, pub, msg, sig, ACCEPT), f"{name}: home {alg} under the wrong label")
            if "ml_dsa_65" in backend:
                pub, sig, v = unb64u(c["key"]["public_key"]), unb64u(c["signatures"]["key"]), backend["ml_dsa_65"]
                check(v.verify("ml_dsa_65", pub, msg, sig, ACCEPT), f"{name}: acceptance")
                check(not v.verify("ml_dsa_65", pub, msg, sig, CARD), f"{name}: acceptance under the wrong label")
                check(not v.verify("ml_dsa_65", pub, msg + b" ", sig, ACCEPT), f"{name}: acceptance of changed bytes")
        for s in d["scenarios"]:
            c, now = d["cards"][s["card"]], when(s["now"])
            if c["purpose"] != s["purpose"]:
                code = "WRONG_PURPOSE"
            elif when(c["made_at"]) > now + timedelta(minutes=5):
                code = "NOT_YET"
            elif when(c["ends_at"]) <= now:
                code = "ENDED"
            elif any(o.get("replaces") == key_id(c) and o["purpose"] == c["purpose"] and home_id(o) == home_id(c)
                     for o in (d["cards"][x] for x in s["others"])):
                code = "REPLACED"
            else:
                code = "OK"
            check(code == s["expect"], f"scenario '{s['name']}': {code}, expected {s['expect']}")
    for f in fails:
        print("FAIL", f)
    if missing:
        print("NOT CHECKED, this OpenSSL is too old: " + ", ".join(missing))
    print(f"{n - len(fails)} of {n} checks passed")
    return 1 if fails else 2 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
