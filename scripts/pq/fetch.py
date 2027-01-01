#!/usr/bin/env python3
"""Downloads the full official test-vector corpus for crypto-kmp's SHA-3/SHAKE, ML-KEM-768
and -1024, ML-DSA-44 and -87, X-Wing, MLKEM1024-P384, HPKE and HKDF, at
pinned commits, and checks every file against
scripts/pq/vectors.sha256. `:crypto:fullVectorsTest` runs every applicable case of it.

Usage: python3 -I scripts/pq/fetch.py <dir> [--check]

Files already in <dir> with the right SHA-256 are kept, so a rerun only fetches what is missing.
--check downloads nothing and only verifies <dir>. Any mismatch, missing file or unlisted file
fails (exit 1). Then:

    ./gradlew :crypto:fullVectorsTest -PpqVectorsDir=<dir>

The corpus is data: nothing in it is executed. Sources and licences:
  usnistgov/ACVP-Server        NIST ACVP JSON (NIST software notice; US-government work)
  csrc.nist.gov CAVP           SHA-3 and SHAKE byte-oriented .rsp files (US-government work)
  C2SP/wycheproof              Apache License 2.0 (LICENSE)
  C2SP/CCTV                    ML-KEM vectors CC0 1.0 (ML-KEM/README.md); the ML-DSA accumulated
                               and sequencehash READMEs state no licence (only hashes are used)
  XKCP/XKCP                    the Keccak team's KATs, CC0 (LICENSE lists no exception for them)
  dconnolly/draft-connolly-cfrg-xwing-kem, cfrg/draft-irtf-cfrg-hpke, hpkewg/hpke-pq,
  cfrg/draft-irtf-cfrg-concrete-hybrid-kems
                               IETF Contributions under BCP 78/79 and the IETF Trust TLP
                               (each repo's CONTRIBUTING.md)
"""

import hashlib
import io
import os
import sys
import time
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "vectors.sha256")

# (directory in the corpus, GitHub repository, pinned commit, files)
GITHUB = [
    ("src/ACVP-Server", "usnistgov/ACVP-Server", "c719d09ba78c58c8a2083f0967c23fafb2e088bc", [
        "README.md",
    ] + ["gen-val/json-files/%s/internalProjection.json" % d for d in [
        "ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204", "ML-DSA-sigGen-FIPS204-tr1",
        "ML-DSA-sigVer-FIPS204", "ML-KEM-encapDecap-FIPS203", "ML-KEM-encapDecap-FIPS203-tr1",
        "ML-KEM-keyGen-FIPS203", "SHA3-256-2.0", "SHA3-512-2.0", "SHAKE-128-1.0",
        "SHAKE-128-FIPS202", "SHAKE-256-1.0", "SHAKE-256-FIPS202",
    ]]),
    ("src/CCTV", "C2SP/CCTV", "b88c4b206254ac543df240097e0f1fcc6a664821", [
        "README.md",
        "ML-DSA/accumulated/README.md",
        "ML-KEM/README.md",
        "sequencehash/README.md",
        "sequencehash/hash/vectors_sha3_256.json",
        "sequencehash/hash/vectors_sha3_512.json",
    ] + ["ML-KEM/%s/ML-KEM-%s.txt%s" % (d, n, ".gz" if d == "modulus" else "")
         for d in ["intermediate", "modulus", "strcmp", "unluckysample"] for n in ["512", "768", "1024"]]),
    ("src/wycheproof", "C2SP/wycheproof", "cb2308fa39a7451e03405ef4796d62dc9924d82d", [
        "LICENSE", "doc/hpke.md", "doc/mldsa.md",
    ] + ["testvectors_v1/%s.json" % f for f in [
        "hkdf_sha256_test", "hkdf_sha384_test", "hkdf_sha512_test",
        "hpke_x25519_decrypt_test", "hpke_x25519_encap_test", "hpke_x25519_sequence_test",
        "mldsa_44_sign_noseed_test", "mldsa_44_sign_seed_test", "mldsa_44_verify_test",
        "mldsa_87_sign_noseed_test", "mldsa_87_sign_seed_test", "mldsa_87_verify_test",
        "mlkem_1024_encaps_test", "mlkem_1024_keygen_seed_test",
        "mlkem_1024_semi_expanded_decaps_test", "mlkem_1024_test",
        "mlkem_768_encaps_test", "mlkem_768_keygen_seed_test",
        "mlkem_768_semi_expanded_decaps_test", "mlkem_768_test",
    ]]),
    ("src/XKCP", "XKCP/XKCP", "79847d2922fff4470ca640dfa9de4fd9ea8be43a", [
        "LICENSE",
        "tests/TestVectors/KeccakF-1600-IntermediateValues.txt",
        "tests/TestVectors/ShortMsgKAT_SHA3-256.txt",
        "tests/TestVectors/ShortMsgKAT_SHA3-512.txt",
        "tests/TestVectors/ShortMsgKAT_SHAKE128.txt",
        "tests/TestVectors/ShortMsgKAT_SHAKE256.txt",
    ]),
    # The draft's vectors are byte-identical from -05 through -11 and at this commit (HEAD).
    ("src/draft-connolly-cfrg-xwing-kem", "dconnolly/draft-connolly-cfrg-xwing-kem",
     "984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd",
     ["LICENSE.md", "CONTRIBUTING.md", "spec/test-vectors.json", "spec/test-vectors.txt"]),
    ("src/draft-irtf-cfrg-hpke", "cfrg/draft-irtf-cfrg-hpke", "b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb",
     ["LICENSE.md", "CONTRIBUTING.md", "test-vectors.json"]),
    ("src/draft-irtf-cfrg-concrete-hybrid-kems", "cfrg/draft-irtf-cfrg-concrete-hybrid-kems",
     "209880faa3930a2208fdc6d1d76e9a9ad22c9a0f",
     ["LICENSE.md", "CONTRIBUTING.md", "test-vectors.json", "negative-test-vectors.json"]),
    ("src/hpke-pq", "hpkewg/hpke-pq", "6433c8fce0b8b749dfc86c1095081a88698ccfab",
     ["LICENSE.md", "CONTRIBUTING.md", "test-vectors.json"]),
]

CAVP = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/"
# (zip in the corpus, URL, directory its .rsp files go to). NIST does not version these: the
# manifest pins their bytes.
ZIPS = [
    ("nist-cavp/sha-3bytetestvectors.zip", CAVP + "sha-3bytetestvectors.zip", "nist-cavp/sha-3bytetestvectors"),
    ("nist-cavp/shakebytetestvectors.zip", CAVP + "shakebytetestvectors.zip", "nist-cavp/shakebytetestvectors"),
]


def read_manifest():
    want = {}
    for line in open(MANIFEST, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, path = line.split(None, 1)
        want[path] = digest
    return want


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def download(url):
    last = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "crypto-kmp-vector-fetch"})
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception as e:  # network errors: retry with backoff
            last = e
            time.sleep(2 ** attempt)
    raise SystemExit("download failed: %s: %s" % (url, last))


def write(root, path, data):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    tmp = full + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, full)


def current(root, path, digest):
    full = os.path.join(root, path)
    return os.path.isfile(full) and sha256(open(full, "rb").read()) == digest


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    check_only = "--check" in sys.argv[1:]
    if len(args) != 1:
        raise SystemExit(__doc__)
    root = os.path.abspath(args[0])
    want = read_manifest()
    planned = set()
    errors = []

    def put(path, data):
        planned.add(path)
        if path not in want:
            errors.append("not in the manifest: %s (sha256 %s)" % (path, sha256(data)))
        elif sha256(data) != want[path]:
            errors.append("sha256 mismatch: %s: got %s, want %s" % (path, sha256(data), want[path]))
        else:
            write(root, path, data)

    for base, repo, commit, files in GITHUB:
        for f in files:
            path = "%s/%s" % (base, f)
            planned.add(path)
            if check_only or current(root, path, want.get(path)):
                continue
            print("fetch", path, flush=True)
            put(path, download("https://raw.githubusercontent.com/%s/%s/%s" % (repo, commit, f)))

    for zpath, url, outdir in ZIPS:
        members = sorted(p for p in want if p.startswith(outdir + "/"))
        planned.add(zpath)
        planned.update(members)
        if check_only or (current(root, zpath, want.get(zpath)) and all(current(root, m, want[m]) for m in members)):
            continue
        data = open(os.path.join(root, zpath), "rb").read() if current(root, zpath, want.get(zpath)) else None
        if data is None:
            print("fetch", zpath, flush=True)
            data = download(url)
            put(zpath, data)
            if sha256(data) != want.get(zpath):
                continue
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = {os.path.basename(i.filename): i for i in z.infolist() if not i.is_dir()}
            for m in members:
                info = names.get(os.path.basename(m))
                if info is None:
                    errors.append("missing from %s: %s" % (zpath, m))
                    continue
                put(m, z.read(info))

    for path, digest in sorted(want.items()):
        if path not in planned:
            errors.append("in the manifest but no source fetches it: %s" % path)
        elif not current(root, path, digest):
            errors.append("missing or wrong: %s" % path)

    if errors:
        print("\n".join(errors), file=sys.stderr)
        raise SystemExit(1)
    print("ok: %d files in %s match %s" % (len(want), root, os.path.relpath(MANIFEST)))


if __name__ == "__main__":
    main()
