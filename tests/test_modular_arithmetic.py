import math
import random

import pytest

from crypto_layer.modular_arithmetic import (
    ModularInverseError, extended_gcd, gcd, mod_add, mod_div, mod_inv, mod_mul, mod_pow,
    mod_sub)


def test_add_sub_mul():
    assert mod_add(5, 9, 7) == 0
    assert mod_add(-1, 0, 7) == 6
    assert mod_sub(3, 5, 7) == 5
    assert mod_sub(5, 5, 7) == 0
    assert mod_mul(6, 6, 7) == 1
    assert mod_mul(0, 123, 7) == 0


def test_modulus_one():
    assert mod_add(5, 5, 1) == 0
    assert mod_pow(5, 3, 1) == 0


@pytest.mark.parametrize("func", [mod_add, mod_sub, mod_mul])
def test_invalid_inputs_basic_ops(func):
    with pytest.raises(ValueError):
        func(1, 2, 0)
    with pytest.raises(ValueError):
        func(1, 2, -5)
    with pytest.raises(TypeError):
        func(1.5, 2, 7)
    with pytest.raises(TypeError):
        func("1", 2, 7)
    with pytest.raises(TypeError):
        func(True, 2, 7)


def test_mod_pow_matches_builtin():
    rng = random.Random(1)
    for _ in range(200):
        b, e, n = rng.randrange(0, 10**6), rng.randrange(0, 10**4), rng.randrange(1, 10**6)
        assert mod_pow(b, e, n) == pow(b, e, n)


def test_mod_pow_edge_cases():
    assert mod_pow(2, 0, 13) == 1
    assert mod_pow(0, 0, 13) == 1
    assert mod_pow(0, 5, 13) == 0
    assert mod_pow(3, -1, 7) == 5        # exposant négatif -> inverse
    with pytest.raises(ModularInverseError):
        mod_pow(2, -1, 4)
    with pytest.raises(ValueError):
        mod_pow(2, 3, 0)
    with pytest.raises(TypeError):
        mod_pow(2, 3.0, 5)


def test_fermat_little_theorem():
    p = 1_000_003
    for a in (2, 3, 12345):
        assert mod_pow(a, p - 1, p) == 1


def test_gcd():
    assert gcd(12, 18) == 6
    assert gcd(0, 5) == 5
    assert gcd(0, 0) == 0
    assert gcd(-12, 18) == 6
    assert gcd(17, 5) == 1
    rng = random.Random(2)
    for _ in range(100):
        a, b = rng.randrange(0, 10**9), rng.randrange(0, 10**9)
        assert gcd(a, b) == math.gcd(a, b)
    with pytest.raises(TypeError):
        gcd(1.0, 2)


def test_extended_gcd_bezout():
    rng = random.Random(3)
    for _ in range(200):
        a, b = rng.randrange(-10**6, 10**6), rng.randrange(-10**6, 10**6)
        g, x, y = extended_gcd(a, b)
        assert g == math.gcd(a, b)
        assert a * x + b * y == g
    assert extended_gcd(0, 0) == (0, 1, 0)
    with pytest.raises(TypeError):
        extended_gcd(1, "2")


def test_mod_inv():
    for n in (7, 101, 2**61 - 1):
        for a in (1, 2, 3, n - 1):
            assert (a * mod_inv(a, n)) % n == 1
    assert mod_inv(-3, 7) == mod_inv(4, 7)
    assert mod_inv(3, 11) == 4


def test_mod_inv_nonexistent():
    with pytest.raises(ModularInverseError):
        mod_inv(4, 8)
    with pytest.raises(ModularInverseError):
        mod_inv(0, 7)
    with pytest.raises(ModularInverseError):
        mod_inv(14, 7)
    with pytest.raises(ValueError):
        mod_inv(3, 0)
    with pytest.raises(TypeError):
        mod_inv(3.5, 7)


def test_mod_inv_large_prime():
    p = 2**256 - 2**32 - 977
    a = 0xDEADBEEF1234567890
    assert (a * mod_inv(a, p)) % p == 1
    assert mod_inv(a, p) == pow(a, -1, p)


def test_mod_div():
    assert mod_div(6, 3, 7) == 2
    assert mod_div(5, 19, 7) == (5 * mod_inv(19, 7)) % 7
    assert (mod_div(10, 3, 101) * 3) % 101 == 10
    with pytest.raises(ModularInverseError):
        mod_div(1, 4, 8)
    with pytest.raises(ValueError):
        mod_div(1, 2, 0)
    with pytest.raises(TypeError):
        mod_div(1.0, 2, 7)
