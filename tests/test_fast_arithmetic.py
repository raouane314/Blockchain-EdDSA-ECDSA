"""Arithmétique rapide (jacobienne, Shamir, tables de base) : doit donner EXACTEMENT les mêmes résultats que l'affine."""

import random

import pytest
from cryptography.hazmat.primitives.asymmetric import ec as lib_ec

from crypto_layer import ecdsa, eddsa
from crypto_layer import elliptic_curve as ec
from crypto_layer.elliptic_curve import (G, INFINITY, N, InvalidCurveError, InvalidPointError, WeierstrassCurve,
                                         is_probable_prime)

RNG = random.Random(2024)


def random_point():
    return ec.scalar_mult_affine(RNG.getrandbits(120) + 1, G)


@pytest.mark.parametrize("bits", [1, 2, 7, 64, 255, 256])
def test_jacobian_scalar_mult_matches_affine(bits):
    for _ in range(5):
        k, q = RNG.getrandbits(bits), random_point()
        assert ec.scalar_mult(k, q) == ec.scalar_mult_affine(k, q)


def test_jacobian_edge_cases_match_affine():
    q = random_point()
    for k in (0, 1, 2, 3, N - 1, N, N + 1, 2 * N, -1, -5, -N):
        assert ec.scalar_mult(k, q) == ec.scalar_mult_affine(k, q)
    assert ec.scalar_mult(5, INFINITY) is INFINITY and ec.scalar_mult(0, G) is INFINITY
    assert ec.scalar_mult(N, G) is INFINITY and ec.scalar_mult(N - 1, G) == ec.point_neg(G)


def test_base_mult_matches_affine_and_library():
    for k in [1, 2, 3, 2**128, N - 1] + [RNG.getrandbits(256) % N for _ in range(10)]:
        point = ec.base_mult(k)
        assert point == ec.scalar_mult_affine(k, G)
        nums = lib_ec.derive_private_key(k, lib_ec.SECP256K1()).public_key().public_numbers()
        assert point == (nums.x, nums.y)
    assert ec.base_mult(0) is INFINITY and ec.base_mult(N) is INFINITY and ec.base_mult(-3) == ec.point_neg(ec.base_mult(3))


def test_base_mult_table_grows_for_large_scalars():
    k = 2 ** 300 + 12345
    assert ec.base_mult(k) == ec.scalar_mult_affine(k, G)


def test_shamir_multi_mult_matches_two_separate_multiplications():
    for _ in range(15):
        u1, u2, q = RNG.getrandbits(256), RNG.getrandbits(256), random_point()
        expected = ec.point_add(ec.scalar_mult_affine(u1, G), ec.scalar_mult_affine(u2, q))
        assert ec.multi_mult(u1, G, u2, q) == expected


def test_shamir_special_cases():
    q = random_point()
    assert ec.multi_mult(5, G, 7, G) == ec.scalar_mult_affine(12, G)                  # P1 = P2
    assert ec.multi_mult(5, G, 5, ec.point_neg(G)) is INFINITY                         # P1 = -P2
    assert ec.multi_mult(0, G, 9, q) == ec.scalar_mult_affine(9, q)
    assert ec.multi_mult(9, G, 0, q) == ec.scalar_mult_affine(9, G)
    assert ec.multi_mult(0, G, 0, q) is INFINITY
    assert ec.multi_mult(3, INFINITY, 4, q) == ec.scalar_mult_affine(4, q)
    assert ec.multi_mult(-3, G, 4, q) == ec.point_add(ec.scalar_mult_affine(-3, G), ec.scalar_mult_affine(4, q))


def test_fast_functions_still_validate_inputs():
    with pytest.raises(InvalidPointError):
        ec.scalar_mult(3, (1, 2))
    with pytest.raises(InvalidPointError):
        ec.multi_mult(1, G, 1, (1, 2))
    with pytest.raises(TypeError):
        ec.scalar_mult(1.5, G)
    with pytest.raises(TypeError):
        ec.base_mult(True)


def test_ecdsa_uses_fast_path_and_stays_correct():
    d, q = ecdsa.generate_keypair()
    assert q == ec.scalar_mult_affine(d, G)
    sig = ecdsa.sign(d, "message")
    assert ecdsa.verify(q, "message", sig) and not ecdsa.verify(q, "autre", sig)
    assert not ecdsa.verify(q, "message", (sig[0], (sig[1] + 1) % N or 1))


def test_ecdsa_verify_is_much_faster_than_before():
    import time
    d, q = ecdsa.generate_keypair()
    sig = ecdsa.sign(d, "m")
    ecdsa.verify(q, "m", sig)
    t0 = time.perf_counter()
    for _ in range(5):
        ecdsa.verify(q, "m", sig)
    fast = (time.perf_counter() - t0) / 5
    t0 = time.perf_counter()
    ec.point_add(ec.scalar_mult_affine(12345678901234567890 << 100, G), ec.scalar_mult_affine(98765432109876543210 << 100, q))
    affine = time.perf_counter() - t0
    assert fast < affine / 3                          # marge très large : mesure relative, pas de seuil absolu


# --- Ed25519 : doublement dédié et table de base ------------------------------------------------------------------

def test_eddsa_dedicated_doubling_matches_unified_addition():
    for _ in range(20):
        p = eddsa.scalar_mult(RNG.getrandbits(100) + 1, eddsa.B)
        assert eddsa.points_equal(eddsa.point_double(p), eddsa.point_add(p, p))
        assert eddsa.is_on_curve(eddsa.point_double(p))
    assert eddsa.points_equal(eddsa.point_double(eddsa.IDENTITY), eddsa.IDENTITY)


def test_eddsa_base_mult_matches_scalar_mult():
    for k in [0, 1, 2, 7, eddsa.L - 1, eddsa.L, 2 ** 255 + 19] + [RNG.getrandbits(253) for _ in range(10)]:
        assert eddsa.points_equal(eddsa.base_mult(k), eddsa.scalar_mult(k, eddsa.B))
    for bad in (-1, 1.5, True):
        with pytest.raises(eddsa.EdDSAError):
            eddsa.base_mult(bad)


def test_eddsa_affine_conversion_roundtrip():
    p = eddsa.scalar_mult(12345, eddsa.B)
    x, y = eddsa.to_affine(p)
    assert eddsa.is_on_curve(eddsa.from_affine(x, y)) and eddsa.points_equal(eddsa.from_affine(x, y), p)
    assert eddsa.to_affine(eddsa.IDENTITY) == (0, 1)


# --- Courbe de Weierstrass générique (courbes personnalisées) ---------------------------------------------------------

def test_custom_curve_group_law_and_order():
    curve = WeierstrassCurve(97, 2, 3, "jouet")
    assert curve.is_on_curve((3, 6)) and not curve.is_on_curve((3, 7)) and curve.is_on_curve(INFINITY)
    assert curve.add((3, 6), (3, 91)) is INFINITY and curve.neg((3, 6)) == (3, 91)
    assert curve.double((3, 6)) == (80, 10) and curve.scalar_mult(5, (3, 6)) is INFINITY      # ordre 5
    points = [(x, y) for x in range(97) for y in range(97) if curve.is_on_curve((x, y))]
    assert len(points) + 1 == 100                                                            # |E| = 100 (borne de Hasse OK)
    assert 100 % 5 == 0                                                                      # l'ordre d'un point divise |E|
    for p1 in points:
        for p2 in points:
            assert curve.add(p1, p2) == curve.add(p2, p1)
            assert curve.is_on_curve(curve.add(p1, p2))
        assert curve.scalar_mult(7, p1) == curve.scalar_mult_affine(7, p1)


def test_custom_curve_every_point_of_a_random_curve_agrees_with_jacobian():
    curve = WeierstrassCurve(10007, 12, 34)
    pts = [(x, y) for x in range(0, 10007, 97) for y in range(10007) if curve.is_on_curve((x, y))][:6]
    assert pts
    for pt in pts:
        for k in (0, 1, 2, 3, 100, 12345):
            assert curve.scalar_mult(k, pt) == curve.scalar_mult_affine(k, pt)
        assert curve.multi_mult(5, pt, 9, pts[0]) == curve.add(curve.scalar_mult_affine(5, pt),
                                                                curve.scalar_mult_affine(9, pts[0]))


@pytest.mark.parametrize("p,a,b", [(97, 0, 0), (91, 2, 3), (2, 1, 1), (3, 1, 1), (-5, 1, 1), (97, 97, 1), (97, 2, 200),
                                   (97, 1.5, 1), (True, 1, 1)])
def test_invalid_curve_parameters_are_rejected(p, a, b):
    with pytest.raises(InvalidCurveError):
        WeierstrassCurve(p, a, b)


def test_prime_test():
    primes = [2, 3, 5, 97, 10007, 2**61 - 1, ec.P, N]
    composites = [0, 1, 4, 91, 561, 1105, 2**61 + 1, ec.P * 3, 3215031751]
    assert all(is_probable_prime(n) for n in primes)
    assert not any(is_probable_prime(n) for n in composites) and not is_probable_prime(True)


def test_secp256k1_module_functions_use_the_generic_class():
    assert ec.SECP256K1.p == ec.P and (ec.SECP256K1.a, ec.SECP256K1.b) == (0, 7)
    assert ec.point_add(G, G) == ec.SECP256K1.double(G)
    with pytest.raises(InvalidPointError, match="secp256k1"):
        ec.point_neg((1, 1))
