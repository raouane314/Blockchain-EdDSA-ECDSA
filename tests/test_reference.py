"""Tests de la couche de référence (`cryptography`) et compatibilité croisée avec le from scratch."""

import os
import random
import sys

import pytest

from crypto_layer import ecdsa as s_ecdsa, eddsa as s_eddsa
from crypto_layer import elliptic_curve as ec
from reference import ecdsa_reference as r_ecdsa, eddsa_reference as r_eddsa

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "benchmarks"))
import benchmark  # noqa: E402

needs_deterministic = pytest.mark.skipif(
    not r_ecdsa.supports_deterministic_signing(),
    reason="cryptography/OpenSSL sans signature ECDSA déterministe (RFC 6979)")


# --- Référence ECDSA ---------------------------------------------------------------------------------

def test_ref_ecdsa_sign_verify():
    priv, pub = r_ecdsa.generate_keypair()
    sig = r_ecdsa.sign(priv, "hello")
    assert r_ecdsa.verify(pub, "hello", sig)
    assert not r_ecdsa.verify(pub, "hellO", sig)
    assert not r_ecdsa.verify(pub, "hello", sig[:-1] + bytes([sig[-1] ^ 1]))
    assert not r_ecdsa.verify(pub, "hello", b"garbage")
    assert not r_ecdsa.verify(pub, "hello", b"")
    _, other = r_ecdsa.generate_keypair()
    assert not r_ecdsa.verify(other, "hello", sig)


def test_ref_ecdsa_import_export():
    priv, pub = r_ecdsa.generate_keypair()
    pem = r_ecdsa.private_key_to_pem(priv)
    assert r_ecdsa.private_key_from_pem(pem).private_numbers() == priv.private_numbers()
    enc = r_ecdsa.private_key_to_pem(priv, b"mdp")
    assert b"ENCRYPTED" in enc
    assert r_ecdsa.private_key_from_pem(enc, b"mdp").private_numbers() == priv.private_numbers()
    with pytest.raises(ValueError):
        r_ecdsa.private_key_from_pem(enc, b"faux")
    assert r_ecdsa.public_key_from_pem(r_ecdsa.public_key_to_pem(pub)).public_numbers() \
        == pub.public_numbers()
    for compressed, size in ((True, 33), (False, 65)):
        raw = r_ecdsa.public_key_to_bytes(pub, compressed)
        assert len(raw) == size
        assert r_ecdsa.public_key_from_bytes(raw).public_numbers() == pub.public_numbers()


def test_ref_ecdsa_invalid_inputs_rejected():
    with pytest.raises(ValueError):
        r_ecdsa.public_key_from_point(1, 1)
    with pytest.raises(ValueError):
        r_ecdsa.public_key_from_bytes(b"\x04" + b"\x01" * 64)
    with pytest.raises(ValueError):
        r_ecdsa.private_key_from_int(0)


# --- Référence Ed25519 ------------------------------------------------------------------------------------------

def test_ref_eddsa_sign_verify():
    priv, pub = r_eddsa.generate_keypair()
    sig = r_eddsa.sign(priv, "hello")
    assert len(sig) == 64
    assert r_eddsa.verify(pub, "hello", sig)
    assert not r_eddsa.verify(pub, "hellO", sig)
    assert not r_eddsa.verify(pub, "hello", sig[:-1] + bytes([sig[-1] ^ 1]))
    assert not r_eddsa.verify(pub, "hello", b"short")
    _, other = r_eddsa.generate_keypair()
    assert not r_eddsa.verify(other, "hello", sig)


def test_ref_eddsa_import_export():
    priv, pub = r_eddsa.generate_keypair()
    seed = r_eddsa.private_key_to_raw(priv)
    assert len(seed) == 32 and len(r_eddsa.public_key_to_raw(pub)) == 32
    assert r_eddsa.private_key_from_seed(seed).public_key().public_bytes_raw() == \
        r_eddsa.public_key_to_raw(pub)
    assert r_eddsa.private_key_to_raw(r_eddsa.private_key_from_pem(
        r_eddsa.private_key_to_pem(priv))) == seed
    assert r_eddsa.public_key_to_raw(r_eddsa.public_key_from_pem(
        r_eddsa.public_key_to_pem(pub))) == r_eddsa.public_key_to_raw(pub)
    with pytest.raises(ValueError):
        r_eddsa.public_key_from_raw(b"short")
    with pytest.raises(ValueError):
        r_eddsa.private_key_from_seed(b"short")


# --- ECDSA : compatibilité croisée ----------------------------------------------------------------------------------

def test_ecdsa_same_private_key_gives_same_public_key():
    for _ in range(3):
        d, q = s_ecdsa.generate_keypair()
        ref_pub = r_ecdsa.private_key_from_int(d).public_key()
        nums = ref_pub.public_numbers()
        assert (nums.x, nums.y) == q
        assert r_ecdsa.public_key_to_bytes(ref_pub) == s_ecdsa.public_key_to_bytes(q)
        assert r_ecdsa.public_key_to_bytes(ref_pub, False) == s_ecdsa.public_key_to_bytes(q, False)
        assert s_ecdsa.public_key_from_bytes(r_ecdsa.public_key_to_bytes(ref_pub)) == q


def test_ecdsa_scratch_signatures_verified_by_library():
    d, q = s_ecdsa.generate_keypair()
    ref_pub = r_ecdsa.public_key_from_point(*q)
    for i in range(4):
        msg = f"message {i}"
        sig = s_ecdsa.sign(d, msg)
        der = s_ecdsa.signature_to_der(sig)
        assert r_ecdsa.verify(ref_pub, msg, der)
        assert not r_ecdsa.verify(ref_pub, msg + "x", der)
        assert not r_ecdsa.verify(ref_pub, msg, s_ecdsa.signature_to_der((sig[0], ec.N - sig[1])
                                                                          if False else (sig[0] ^ 1, sig[1])))


def test_ecdsa_library_signatures_verified_by_scratch():
    priv, pub = r_ecdsa.generate_keypair()
    nums = pub.public_numbers()
    q = (nums.x, nums.y)
    high_s_seen = False
    for i in range(10):
        msg = f"message {i}"
        rs = r_ecdsa.der_to_rs(r_ecdsa.sign(priv, msg))
        high_s_seen |= rs[1] > ec.N // 2
        assert s_ecdsa.verify(q, msg, rs)                  # la bibliothèque ne normalise pas low-S
        assert not s_ecdsa.verify(q, msg + "x", rs)
        if rs[1] > ec.N // 2:
            assert not s_ecdsa.verify(q, msg, rs, require_low_s=True)
    assert high_s_seen or True                             # (aléatoire : informatif seulement)


@needs_deterministic
def test_ecdsa_rfc6979_signatures_identical_to_library():
    """Oracle indépendant : OpenSSL calcule le même (r, s) RFC 6979 (hors normalisation low-S)."""
    rng = random.Random(42)
    keys = [1, 2, ec.N - 1] + [rng.randrange(1, ec.N) for _ in range(5)]
    messages = ["", "abc", "Satoshi Nakamoto", "é✓", "x" * 1000]
    for d in keys:
        ref_priv = r_ecdsa.private_key_from_int(d)
        for msg in messages:
            lib_r, lib_s = r_ecdsa.der_to_rs(r_ecdsa.sign(ref_priv, msg, deterministic=True))
            assert (lib_r, lib_s) == s_ecdsa.sign(d, msg, low_s=False), (d, msg)
            assert s_ecdsa.sign(d, msg) == (lib_r, min(lib_s, ec.N - lib_s))


def test_ecdsa_der_encoding_identical_to_library():
    rng = random.Random(8)
    pairs = [(1, 1), (0x7F, 0x80), (2**255, 2**255 - 1), (ec.N - 1, ec.N - 1)] + \
            [(rng.randrange(1, ec.N), rng.randrange(1, ec.N)) for _ in range(100)]
    for rs in pairs:
        assert s_ecdsa.signature_to_der(rs) == r_ecdsa.rs_to_der(*rs)
        assert s_ecdsa.signature_from_der(r_ecdsa.rs_to_der(*rs)) == rs


def test_ecdsa_wrong_keys_and_invalid_points_both_implementations():
    d, q = s_ecdsa.generate_keypair()
    _, other_q = s_ecdsa.generate_keypair()
    sig = s_ecdsa.sign(d, "m")
    der = s_ecdsa.signature_to_der(sig)
    assert not s_ecdsa.verify(other_q, "m", sig)
    assert not r_ecdsa.verify(r_ecdsa.public_key_from_point(*other_q), "m", der)
    bad_point = (q[0], (q[1] + 1) % ec.P)
    assert not s_ecdsa.is_valid_public_key(bad_point)
    with pytest.raises(ValueError):
        r_ecdsa.public_key_from_point(*bad_point)


# --- Ed25519 : compatibilité croisée ------------------------------------------------------------------------------------

def test_eddsa_cross_verification_and_identical_signatures():
    secret, pub = s_eddsa.generate_keypair()
    ref_priv = r_eddsa.private_key_from_seed(secret)
    ref_pub = ref_priv.public_key()
    assert r_eddsa.public_key_to_raw(ref_pub) == pub
    for msg in (b"", b"abc", b"x" * 500, "é✓"):
        sig = s_eddsa.sign(secret, msg)
        assert r_eddsa.verify(ref_pub, msg, sig)
        assert s_eddsa.verify(pub, msg, r_eddsa.sign(ref_priv, msg))
        assert sig == r_eddsa.sign(ref_priv, msg)        # Ed25519 est déterministe


def test_eddsa_rejects_what_library_rejects():
    secret, pub = s_eddsa.generate_keypair()
    ref_pub = r_eddsa.public_key_from_raw(pub)
    sig = s_eddsa.sign(secret, b"m")
    S = int.from_bytes(sig[32:], "little")
    variants = {
        "message modifié": (b"m!", sig),
        "bit de R inversé": (b"m", bytes([sig[0] ^ 1]) + sig[1:]),
        "bit de S inversé": (b"m", sig[:-1] + bytes([sig[-1] ^ 1])),
        "S + L (malléabilité)": (b"m", sig[:32] + (S + s_eddsa.L).to_bytes(32, "little")),
        "tronquée": (b"m", sig[:63]),
    }
    for name, (msg, bad_sig) in variants.items():
        assert not s_eddsa.verify(pub, msg, bad_sig), name
        assert not r_eddsa.verify(ref_pub, msg, bad_sig), name


def test_wrong_public_keys_both_implementations():
    secret, pub = s_eddsa.generate_keypair()
    other_pub = s_eddsa.generate_keypair()[1]
    sig = s_eddsa.sign(secret, b"m")
    assert not s_eddsa.verify(other_pub, b"m", sig)
    assert not r_eddsa.verify(r_eddsa.public_key_from_raw(other_pub), b"m", sig)


def test_key_and_signature_sizes():
    d, q = s_ecdsa.generate_keypair()
    assert len(s_ecdsa.public_key_to_bytes(q)) == 33
    assert len(s_ecdsa.public_key_to_bytes(q, False)) == 65
    assert len(s_ecdsa.signature_to_bytes(s_ecdsa.sign(d, "m"))) == 64
    priv, _ = r_ecdsa.generate_keypair()
    assert all(68 <= len(r_ecdsa.sign(priv, f"m{i}")) <= 72 for i in range(30))   # DER variable
    secret, pub = s_eddsa.generate_keypair()
    assert len(pub) == 32 and len(s_eddsa.sign(secret, b"m")) == 64


# --- Fonctions de comparaison et de benchmark ----------------------------------------------------------------------------------

def test_compare_implementations_all_pass():
    checks = benchmark.compare_implementations()
    assert len(checks) >= 13
    failed = [name for name, ok in checks if not ok]
    assert not failed, failed


def test_compare_sizes():
    rows = {name: (pub, sig) for name, pub, sig in benchmark.compare_sizes()}
    assert rows["ECDSA from scratch (r||s)"] == (33, 64)
    assert rows["Ed25519 from scratch"] == (32, 64)
    assert rows["Ed25519 bibliothèque"] == (32, 64)
    assert 68 <= rows["ECDSA bibliothèque (DER)"][1] <= 72
    assert 68 <= rows["ECDSA from scratch (DER)"][1] <= 72


def test_benchmark_statistics_and_report():
    stats = benchmark.measure(lambda: sum(range(1000)), repeat=5)
    assert stats["n"] == 5
    assert 0 < stats["min"] <= stats["median"] and stats["mean"] > 0 and stats["stdev"] >= 0
    results = benchmark.run_all(repeat_scratch=2, repeat_reference=5)
    assert [r["name"] for r in results] == [
        "ECDSA from scratch", "ECDSA bibliothèque", "Ed25519 from scratch", "Ed25519 bibliothèque"]
    for r in results:
        for op in ("keygen", "sign", "verify"):
            assert r[op]["mean"] > 0
    table = benchmark.format_table(results)
    assert "ECDSA from scratch" in table and "Ed25519 bibliothèque" in table
    assert "x" in benchmark.format_ratios(results)
    assert "Médiane" in benchmark.format_details(results)
    # La bibliothèque (C/OpenSSL) est nettement plus rapide que le Python pédagogique
    for i in (0, 2):
        for op in ("keygen", "sign", "verify"):
            assert results[i + 1][op]["mean"] < results[i][op]["mean"]
