#!/usr/bin/env python3
"""Opens spec/test-vectors/key-file-v1.json with Python's own scrypt and AES-GCM (package: cryptography), sharing no code
with the SDK. Usage: python3 tools/check_key_file.py"""
import base64, hashlib, json, pathlib, sys
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

v = json.loads((pathlib.Path(__file__).parent.parent / "spec/test-vectors/key-file-v1.json").read_text())
b = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
jcs = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()  # enough for these ASCII fields
fails = 0


def open_with(phrase):
    f = v["key_file"]
    k = f["kdf"]
    key = hashlib.scrypt(" ".join(phrase.lower().split()).encode(), salt=b(k["salt"]), n=k["n"], r=k["r"], p=k["p"], dklen=32, maxmem=2**28)
    return AESGCM(key).decrypt(b(f["nonce"]), b(f["box"]), jcs({x: y for x, y in f.items() if x != "box"}))


def check(name, good):
    global fails
    print(("ok    " if good else "FAIL  ") + name)
    fails += not good


plain = open_with(v["phrase"])
got = json.loads(plain)
check("opens with the right phrase", True)
check("contents are 1024 bytes", len(plain) == 1024)
check("same key inside", b(got["ml_dsa_65_seed"]).hex() == v["expect"]["seed_hex"])
check("same name and codes", [got["authority"], got["normal_code"], got["duress_code"]] == [v["expect"][x] for x in ("authority", "normal_code", "duress_code")])
try:
    open_with(v["phrase"] + "s")
    check("wrong phrase refused", False)
except InvalidTag:
    check("wrong phrase refused", True)
print(f"failures {fails}")
sys.exit(bool(fails))
