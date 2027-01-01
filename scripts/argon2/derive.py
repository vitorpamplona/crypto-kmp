#!/usr/bin/env python3
"""Derives Argon2id and BLAKE2b known answers for what the published vectors leave out.

Usage: python3 -I scripts/argon2/derive.py <dir>      (<dir> as for generate.py)

Needs `argon2-cffi-bindings` (the reference C implementation) and `cryptography` (OpenSSL's own
Argon2, 3.2 or later): two implementations that share no code with each other or with crypto-kmp.
Before it derives anything, both have to reproduce every published Argon2id case generate.py knows,
and Python's hashlib the published BLAKE2b ones: the authors' known answers and the combined hash
of RFC 7693 Appendix E, which covers digests of 20, 32, 48 and 64 bytes. Then each new Argon2id case
is computed with both, and any difference stops the script.

No published case has: the least memory, memory that is no multiple of 4 * parallelism, outputs of
4 to 23 bytes or around the 64 where H' changes, an empty, blank, long or non-ASCII password, a long
salt, or only one of secret and associated data. `xx*n` in a row is the byte xx, n times.
"""

import hashlib
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate  # noqa: E402
from _argon2_cffi_bindings import ffi, lib  # noqa: E402
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: E402

SALT = b"somesaltsomesalt"
APPENDIX_E = "c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475"


def reference(t, m, p, password, salt, secret, ad, length):
    out = ffi.new("uint8_t[]", length)
    keep = [ffi.new("uint8_t[]", x) if x else ffi.NULL for x in (password, salt, secret, ad)]
    context = ffi.new("argon2_context *", dict(
        out=out, outlen=length, version=lib.ARGON2_VERSION_13,
        pwd=keep[0], pwdlen=len(password), salt=keep[1], saltlen=len(salt),
        secret=keep[2], secretlen=len(secret), ad=keep[3], adlen=len(ad),
        t_cost=t, m_cost=m, lanes=p, threads=1,
        allocate_cbk=ffi.NULL, free_cbk=ffi.NULL, flags=lib.ARGON2_DEFAULT_FLAGS))
    code = lib.argon2_ctx(context, lib.Argon2_id)
    assert code == lib.ARGON2_OK, code
    return bytes(ffi.buffer(out, length))


def openssl(t, m, p, password, salt, secret, ad, length):
    return Argon2id(salt=salt, length=length, iterations=t, lanes=p, memory_cost=m,
                    ad=ad or None, secret=secret or None).derive(password)


def both(t, m, p, password, salt, secret, ad, length):
    a = reference(t, m, p, password, salt, secret, ad, length)
    b = openssl(t, m, p, password, salt, secret, ad, length)
    assert a == b, ("the implementations differ", t, m, p, length)
    return a


def cases():
    """(name, iterations, memoryKiB, parallelism, password, salt, secret, associatedData, length)"""
    pw = b"password"
    out = [
        ("least memory", 1, 8, 1, pw, SALT, b"", b"", 32),
        ("least memory for 4 lanes", 1, 32, 4, pw, SALT, b"", b"", 32),
        ("least memory for 31 lanes", 2, 248, 31, pw, SALT, b"", b"", 32),
        ("memory rounded down", 2, 47, 3, pw, SALT, b"", b"", 32),
        ("memory rounded down to the least", 1, 11, 1, pw, SALT, b"", b"", 32),
        ("segment of 128 blocks", 2, 512, 1, pw, SALT, b"", b"", 32),
        ("segment of 129 blocks", 1, 516, 1, pw, SALT, b"", b"", 32),
        ("segment of 257 blocks", 1, 1028, 1, pw, SALT, b"", b"", 32),
        ("segments of 129 blocks, 2 lanes", 3, 1032, 2, pw, SALT, b"", b"", 32),
        ("20 iterations", 20, 16, 1, pw, SALT, b"", b"", 32),
    ]
    out += [("output of %d" % n, 1, 8, 1, pw, SALT, b"", b"", n)
            for n in (4, 5, 16, 31, 33, 63, 64, 65, 95, 96, 97, 128, 129, 1024)]
    # With this salt H0 hashes 56 bytes besides the password: 72 and 200 fill its last block exactly.
    texts = [("empty", b""), ("one byte", b"a"), ("one space", b" "), ("eight spaces", b" " * 8),
             ("leading space", b" password"), ("trailing space", b"password "), ("tab and line breaks", b"\t\r\n"),
             ("one zero byte", b"\0"), ("zero and high bytes", bytes([0, 255, 0, 128])),
             ("trailing zero byte", b"password\0"),
             ("UTF-8", "pässwörd пароль 密码 \U0001F511".encode())]
    texts += [("%d bytes" % n, b"a" * n) for n in (71, 72, 73, 127, 128, 129, 199, 200, 201, 1000, 1 << 20)]
    out += [("password: " + n, 1, 16, 1, p, SALT, b"", b"", 32) for n, p in texts]
    out += [("salt of %d" % n, 1, 16, 1, pw, b"Z" * n, b"", b"", 32) for n in (8, 9, 64, 128, 1000)]
    out += [
        ("secret of 1", 1, 16, 1, pw, SALT, b"\x03", b"", 32),
        ("secret of 200", 1, 16, 1, pw, SALT, b"\x03" * 200, b"", 32),
        ("associated data of 1", 1, 16, 1, pw, SALT, b"", b"\x03", 32),
        ("associated data of 200", 1, 16, 1, pw, SALT, b"", b"\x04" * 200, 32),
        ("empty password, secret and associated data", 1, 16, 1, b"", SALT, b"\x03" * 32, b"\x04" * 32, 32),
    ]
    rng = random.Random(9106)
    pick = lambda low, high: bytes(rng.randrange(256) for _ in range(rng.randint(low, high)))
    for n in range(40):
        p = rng.randint(1, 9)
        out.append(("random %d" % n, rng.randint(1, 4), 8 * p + rng.randint(0, 300), p, pick(0, 40), pick(8, 40),
                    pick(0, 20), pick(0, 20), rng.randint(4, 140)))
    return out


def field(x):
    if isinstance(x, bytes):
        return "%02x*%d" % (x[0], len(x)) if len(x) > 64 and len(set(x)) == 1 else x.hex()
    return str(x)


def sequence(length, seed):
    """RFC 7693 Appendix E's selftest_seq."""
    a, b, out = (0xDEAD4BAD * seed) & 0xFFFFFFFF, 1, bytearray()
    for _ in range(length):
        a, b = b, (a + b) & 0xFFFFFFFF
        out.append(b >> 24)
    return bytes(out)


def main(root):
    files = generate.load(root)
    published = generate.published(files)
    for source, t, m, p, password, salt, secret, ad, tag in published:
        assert both(t, m, p, password, salt, secret, ad, len(tag)) == tag, (source, t, m, p)
    known = generate.blake2b_cases(files)
    assert all(hashlib.blake2b(message).digest() == digest for message, digest in known)
    combined = hashlib.blake2b(digest_size=32)
    for size in (20, 32, 48, 64):
        for length in (0, 3, 128, 129, 255, 1024):
            message = sequence(length, length)
            combined.update(hashlib.blake2b(message, digest_size=size).digest())
            combined.update(hashlib.blake2b(message, digest_size=size, key=sequence(size, size)).digest())
    assert combined.hexdigest() == APPENDIX_E

    rows = ["|".join([c[0]] + [field(x) for x in c[1:8]] + [both(*c[1:]).hex()]) for c in cases()]
    generate.write("commonTest", "kdf", "Argon2idDerivedVectors.kt", [
        "Generated by scripts/argon2/derive.py: do not edit.",
        "Cases no published Argon2id vector covers, each computed with the reference C implementation and",
        "with OpenSSL, which had to agree, after both reproduced all %d published cases." % len(published)],
        generate.array("ARGON2ID_DERIVED_VECTORS", generate.FIELDS.replace("source", "name") + ", xx*n being the byte xx n times", rows))
    digests = [hashlib.blake2b(bytes(i & 255 for i in range(4 * n)), digest_size=n).hexdigest() for n in range(1, 65)]
    generate.write("commonTest", "blake2", "Blake2bDerivedVectors.kt", [
        "Generated by scripts/argon2/derive.py: do not edit.",
        "Every digest size, computed with Python's hashlib after it reproduced the authors' %d known" % len(known),
        "answers and RFC 7693 Appendix E."],
        generate.array("BLAKE2B_SIZE_VECTORS", "The digest of n bytes, from 1 to 64, of the 4n bytes 0, 1, 2, ...", digests))
    print("derived %d Argon2id cases and %d BLAKE2b digests, after %d published cases" % (len(rows), len(digests), len(published)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
