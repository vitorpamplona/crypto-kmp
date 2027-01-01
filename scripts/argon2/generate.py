#!/usr/bin/env python3
"""Turns the published Argon2id and BLAKE2b test vectors into Kotlin data for the tests.

Usage: python3 -I scripts/argon2/generate.py <dir>

Downloads the files below into <dir>, at pinned commits, unless they are there already, and checks
each against its SHA-256. They are data: nothing in them is executed. Sources and licences:
  rfc9106.txt             RFC 9106 §5.3: one case, with the memory after each pass (IETF Trust)
  ref-test.c              the reference implementation's test.c, CC0 1.0 or Apache License 2.0
  ref-kat-argon2id        its known-answer file: RFC 9106's case with the whole memory (as above)
  go-argon2_test.go       golang.org/x/crypto, BSD 3-clause
  sodium-pwhash_argon2id  libsodium's test and its expected output, ISC
  blake2-kat.json         the BLAKE2 authors' known answers, CC0 1.0

Only Argon2id, version 0x13, is taken: the files hold Argon2i, Argon2d and version 0x10 too. A
vector is one '|'-separated string: source|iterations|memoryKiB|parallelism|password|salt|secret|
associatedData|output, lowercase hex. The cases over 8 MiB go to jvmTest, the rest to commonTest.
"""

import hashlib
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
PACKAGE = os.path.join("kotlin", "com", "vitorpamplona", "crypto")
RAW = "https://raw.githubusercontent.com/"
REF = RAW + "P-H-C/phc-winner-argon2/f57e61e19229e23c4445b85494dbf7c07de721cb/"
SODIUM = RAW + "jedisct1/libsodium/0057d1cf87ef9249f609819e87d721abf12a438a/test/default/"

# name: (URL, SHA-256)
FILES = {
    "rfc9106.txt": ("https://www.rfc-editor.org/rfc/rfc9106.txt",
                    "855c06f060379e34285e83a217e9069b5c72e161a1e54df9af5cd88dbb231f31"),
    "ref-test.c": (REF + "src/test.c",
                   "ec518844e823fb6a1bd38f79f2b5d1bbddf23f490c0a343c450aa8e3f5af5988"),
    "ref-kat-argon2id": (REF + "kats/argon2id",
                         "ba05643e504fc5778dda99e2d9f42ebe7d22ebb3923cc719fd591b1b14a8d28d"),
    "go-argon2_test.go": (RAW + "golang/crypto/9fdfd382df7f17deb32950432791f73cc86f1ffd/argon2/argon2_test.go",
                          "3c5d683e91556a09a1cfc5874134dd377fab6bc06621f1a55ebb1f4847b43e45"),
    "sodium-pwhash_argon2id.c": (SODIUM + "pwhash_argon2id.c",
                                 "a470b416285987053d35aa438aed83bdd765b582e3db3cb24c88113f2a3977ac"),
    "sodium-pwhash_argon2id.exp": (SODIUM + "pwhash_argon2id.exp",
                                   "cc71bbb6734516707d61d64944883803688857edc7383bc0d273646fa603beeb"),
    "blake2-kat.json": (RAW + "BLAKE2/BLAKE2/ed1974ea83433eba7b2d95c5dcd9ac33cb847913/testvectors/blake2-kat.json",
                        "5031ac14800798ae15cee79c04d65e326a575f2c968c7e2846a79bd07a1c0e61"),
}


def load(root):
    """The files' bytes by name, downloaded when missing, each checked against its SHA-256."""
    os.makedirs(root, exist_ok=True)
    out = {}
    for name, (url, digest) in FILES.items():
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            req = urllib.request.Request(url, headers={"User-Agent": "crypto-kmp-vector-fetch"})
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
            with open(path, "wb") as f:
                f.write(data)
        with open(path, "rb") as f:
            out[name] = f.read()
        got = hashlib.sha256(out[name]).hexdigest()
        if got != digest:
            raise SystemExit("sha256 mismatch: %s: got %s, want %s" % (name, got, digest))
    return out


def rfc_case(files):
    """RFC 9106 §5.3: its row, H0, and the memory words it prints after each pass."""
    text = files["rfc9106.txt"].decode().split("5.3.  Argon2id Test Vectors")[-1].split("6.  IANA Considerations")[0]

    def octets(label, size):
        found = bytes.fromhex("".join(re.search(re.escape(label) + r":((?:\s+[0-9a-f]{2}\b)+)", text).group(1).split()))
        assert len(found) == size, (label, len(found))
        return found

    row = ("rfc9106", 3, 32, 4, octets("Password[32]", 32), octets("Salt[16]", 16), octets("Secret[8]", 8),
           octets("Associated data[12]", 12), octets("Tag", 32))
    return row, octets("Pre-hashing digest", 64), memory_words(text)


def memory_words(text):
    """[(pass, block, word index, value)] of the 'Block 0000 [  0]: ...' lines."""
    out, current = [], None
    for line in text.splitlines():
        m = re.search(r"After pass (\d+):", line)
        if m:
            current = int(m.group(1))
        m = re.search(r"Block (\d+) \[\s*(\d+)\]: ([0-9a-f]{16})", line)
        if m:
            out.append((current, int(m.group(1)), int(m.group(2)), m.group(3)))
    return out


def reference_cases(files):
    text = files["ref-test.c"].decode().split('printf("Test Argon2id version number')[1]
    calls = re.findall(r'hashtest\(version, (\d+), (\d+), (\d+), "([^"]*)", "([^"]*)",\s*"([0-9a-f]{64})"', text)
    return [("reference", int(t), 1 << int(m), int(p), pw.encode(), salt.encode(), b"", b"", bytes.fromhex(tag))
            for t, m, p, pw, salt, tag in calls]


def go_cases(files):
    text = files["go-argon2_test.go"].decode()
    found = re.findall(r'mode: argon2id, time: (\d+), memory: (\d+), threads: (\d+),\s*hash: "([0-9a-f]+)"', text)
    assert '[]byte("password"), []byte("somesalt")' in text
    return [("go", int(t), int(m), int(p), b"password", b"somesalt", b"", b"", bytes.fromhex(tag))
            for t, m, p, tag in found]


def sodium_cases(files):
    """crypto_pwhash reads the first 16 bytes of each salt, and memlimit is in bytes."""
    text = files["sodium-pwhash_argon2id.c"].decode()
    expected = files["sodium-pwhash_argon2id.exp"].decode().splitlines()
    entry = re.compile(r'\{((?:\s*"[0-9a-f]*")+),\s*(\d+),\s*((?:"[0-9a-f]*"\s*)+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)\s*\}')
    out = []
    for number, m in enumerate(entry.finditer(text)):
        pw, pwlen, salt, outlen, t, mem, p = m.groups()
        # One line per case; the fourth asks for 5 bytes, which libsodium refuses.
        if not re.fullmatch("[0-9a-f]+", expected[number]):
            assert int(outlen) == 5
            continue
        tag = bytes.fromhex(expected[number])
        assert len(tag) == int(outlen)
        quoted = lambda s: bytes.fromhex(re.sub(r'[\s"]', "", s))
        out.append(("libsodium", int(t), int(mem) // 1024, int(p), quoted(pw)[:int(pwlen)], quoted(salt)[:16], b"", b"", tag))
    return out


def published(files):
    rows = [rfc_case(files)[0]] + reference_cases(files) + go_cases(files) + sodium_cases(files)
    assert [sum(r[0] == s for r in rows) for s in ("rfc9106", "reference", "go", "libsodium")] == [1, 8, 8, 9]
    return rows


def blake2b_cases(files):
    """[(input, digest)] of the unkeyed BLAKE2b-512 known answers: input n is the bytes 0 to n - 1."""
    rows = [(bytes.fromhex(v["in"]), bytes.fromhex(v["out"])) for v in json.loads(files["blake2-kat.json"])
            if v["hash"] == "blake2b" and v["key"] == ""]
    assert [r[0] for r in rows] == [bytes(range(n)) for n in range(256)]
    return rows


def kotlin_row(row):
    return "|".join(x.hex() if isinstance(x, bytes) else str(x) for x in row)


def array(name, doc, rows):
    return ["", "/** %s */" % doc, "internal val %s: Array<String> =" % name, "    arrayOf("] + \
        ['        "%s",' % r for r in rows] + ["    )"]


def write(source_set, package, name, comment, body):
    header = open(os.path.join(ROOT, "spotless", "copyright.kt")).read().rstrip("\n")
    path = os.path.join(ROOT, "crypto", "src", source_set, PACKAGE, package, name)
    lines = [header, "package com.vitorpamplona.crypto." + package, ""] + ["// " + c for c in comment] + body
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as out:
        out.write("\n".join(lines) + "\n")


FIELDS = "source|iterations|memoryKiB|parallelism|password|salt|secret|associatedData|output"
SOURCES = [
    "Generated by scripts/argon2/generate.py, which pins the sources: do not edit.",
    "RFC 9106 §5.3; the Argon2 reference implementation's test.c and known answers (CC0 1.0 or Apache",
    "License 2.0); golang.org/x/crypto's argon2_test.go (Copyright 2009 The Go Authors, BSD 3-clause);",
    "libsodium's pwhash_argon2id (Copyright (c) 2013-2026 Frank Denis, ISC). Argon2id 0x13 only.",
]


def main(root):
    files = load(root)
    rows = published(files)
    small = [r for r in rows if r[2] <= 8192]
    large = [r for r in rows if r[2] > 8192]
    _, h0, words = rfc_case(files)
    # The reference's file has the same case with every word: the RFC's have to be among them.
    full = memory_words(files["ref-kat-argon2id"].decode())
    assert len(full) == 3 * 32 * 128 and len(words) == 24 and set(words) <= set(full)
    memory = [hashlib.sha256(b"".join(int(w[3], 16).to_bytes(8, "little") for w in full if w[0] == p)).hexdigest()
              for p in range(3)]
    write("commonTest", "kdf", "Argon2idVectors.kt", SOURCES,
          array("ARGON2ID_VECTORS", FIELDS, map(kotlin_row, small)) +
          ["", "/** RFC 9106 §5.3's pre-hashing digest, H0. */", "internal const val ARGON2ID_RFC_H0: String =",
           '    "%s"' % h0.hex()] +
          array("ARGON2ID_RFC_WORDS", "The memory words RFC 9106 §5.3 prints: pass|block|index|value",
                ["%d|%d|%d|%s" % w for w in words]) +
          array("ARGON2ID_RFC_MEMORY_SHA256", "SHA-256 of all 32 blocks after each pass, from the reference's known answers", memory))
    write("jvmTest", "kdf", "Argon2idLargeVectors.kt", SOURCES[:3] + ["The cases over 8 MiB."],
          array("ARGON2ID_LARGE_VECTORS", FIELDS, map(kotlin_row, large)))
    blake = blake2b_cases(files)
    write("commonTest", "blake2", "Blake2bVectors.kt", [
        "Generated by scripts/argon2/generate.py, which pins the source: do not edit.",
        "The BLAKE2 authors' blake2-kat.json (CC0 1.0), its unkeyed BLAKE2b-512 cases."],
        array("BLAKE2B_512_VECTORS", "Digest n is that of the n bytes 0, 1, ..., n - 1", [d.hex() for _, d in blake]))
    print("Argon2id: %d cases for commonTest, %d for jvmTest; BLAKE2b: %d" % (len(small), len(large), len(blake)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
