"""Tests de la courbe secp256k1 (arithmétique affine from scratch)."""

import random

import pytest
from cryptography.hazmat.primitives.asymmetric import ec as lib_ec

from crypto_layer import elliptic_curve as ec
from crypto_layer.elliptic_curve import (
    G, INFINITY, N, P, InvalidPointError, is_on_curve, point_add, point_double,
    point_neg, scalar_mult)


def lib_public_point(k):
    """Oracle : point k·G calculé par la bibliothèque `cryptography` (OpenSSL)."""
    nums = lib_ec.derive_private_key(k, lib_ec.SECP256K1()).public_key().public_numbers()
    return nums.x, nums.y


def test_official_parameters():
    assert P == 2**256 - 2**32 - 977
    assert (ec.A, ec.B, ec.H) == (0, 7, 1)
    assert is_on_curve(G)
    assert (G[1] ** 2 - G[0] ** 3 - 7) % P == 0
    assert scalar_mult(N, G) is INFINITY             # G est d'ordre n
    assert scalar_mult(N - 1, G) is not INFINITY


def test_n_is_prime_group_order():
    # Test de Fermat/Miller-Rabin élémentaire : N et P sont premiers (paramètres cohérents)
    for prime in (P, N):
        assert pow(2, prime - 1, prime) == 1
        assert pow(3, prime - 1, prime) == 1


def test_infinity_is_on_curve():
    assert is_on_curve(INFINITY)


@pytest.mark.parametrize("bad", [
    (1, 1), (0, 0), (-1, 2), (P, 0), (G[0], G[1] + 1), (G[0] + P, G[1]), (G[0], G[1] + P),
    (1.0, 2.0), "abc", (1,), (1, 2, 3), (True, 1), (None, None), [G[0], G[1]], 5, b"xx", (),
])
def test_invalid_points_rejected_everywhere(bad):
    assert not is_on_curve(bad)
    with pytest.raises(InvalidPointError):
        point_add(bad, G)
    with pytest.raises(InvalidPointError):
        point_add(G, bad)
    with pytest.raises(InvalidPointError):
        point_double(bad)
    with pytest.raises(InvalidPointError):
        point_neg(bad)
    with pytest.raises(InvalidPointError):
        scalar_mult(2, bad)


def test_known_small_multiples():
    two_g = (0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
             0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A)
    three_g = (0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9,
               0x388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672)
    assert point_double(G) == two_g == point_add(G, G) == scalar_mult(2, G)
    assert scalar_mult(3, G) == three_g == point_add(two_g, G) == point_add(G, two_g)


def test_scalar_mult_against_library_oracle():
    rng = random.Random(2024)
    scalars = [1, 2, 3, 7, 255, 256, 2**128, 2**255, N - 1, N - 2] + \
              [rng.randrange(1, N) for _ in range(15)]
    for k in scalars:
        assert scalar_mult(k, G) == lib_public_point(k), k


def test_addition_against_library_oracle():
    rng = random.Random(7)
    for _ in range(5):
        a, b = rng.randrange(1, N), rng.randrange(1, N)
        assert point_add(scalar_mult(a, G), scalar_mult(b, G)) == lib_public_point((a + b) % N)


def test_infinity_cases():
    assert point_add(INFINITY, G) == G
    assert point_add(G, INFINITY) == G
    assert point_add(INFINITY, INFINITY) is INFINITY
    assert point_double(INFINITY) is INFINITY
    assert point_neg(INFINITY) is INFINITY
    assert scalar_mult(0, G) is INFINITY
    assert scalar_mult(5, INFINITY) is INFINITY
    assert scalar_mult(0, INFINITY) is INFINITY


def test_opposite_points_and_negation():
    minus_g = point_neg(G)
    assert minus_g == (G[0], P - G[1])
    assert is_on_curve(minus_g)
    assert point_add(G, minus_g) is INFINITY
    assert point_add(minus_g, G) is INFINITY
    assert point_neg(minus_g) == G
    assert scalar_mult(N - 1, G) == minus_g


def test_doubling_with_zero_y_is_infinity():
    # secp256k1 n'a pas de point d'ordre 2 (n est premier) ; on teste donc la branche en
    # appelant directement l'opération interne sur un point fictif (y = 0).
    assert ec._double((5, 0)) is INFINITY


def test_group_laws():
    a, b, c = scalar_mult(7, G), scalar_mult(11, G), scalar_mult(13, G)
    assert point_add(a, b) == point_add(b, a)                                   # commutativité
    assert point_add(point_add(a, b), c) == point_add(a, point_add(b, c))       # associativité
    assert point_add(a, b) == scalar_mult(18, G)
    assert point_add(a, point_neg(a)) is INFINITY                               # inverse


def test_scalar_mult_properties():
    assert scalar_mult(1, G) == G
    assert scalar_mult(N, G) is INFINITY
    assert scalar_mult(N + 5, G) == scalar_mult(5, G)
    assert scalar_mult(-5, G) == point_neg(scalar_mult(5, G))
    k1, k2 = 123456789123456789, 987654321987654321
    assert scalar_mult(k1 + k2, G) == point_add(scalar_mult(k1, G), scalar_mult(k2, G))
    assert scalar_mult(k1 * 3, G) == scalar_mult(3, scalar_mult(k1, G))
    for k in (2, 3, 100, 2**200 + 17):
        assert is_on_curve(scalar_mult(k, G))


@pytest.mark.parametrize("bad_k", [2.5, "2", None, True, [2]])
def test_scalar_mult_invalid_scalar(bad_k):
    with pytest.raises(TypeError):
        scalar_mult(bad_k, G)


def test_results_stay_on_curve_for_random_scalars():
    rng = random.Random(11)
    for _ in range(10):
        assert is_on_curve(scalar_mult(rng.randrange(1, N), G))
