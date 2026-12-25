"""Tests Ed25519 (RFC 8032) de l'implémentation from scratch."""

import hashlib
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto_layer import eddsa
from crypto_layer.eddsa import EdDSAError, L, P

# Vecteurs officiels RFC 8032 §7.1 : (graine secrète, clé publique, message, signature).
# Les graines et clés publiques des 5 tests proviennent de la RFC. Les signatures complètes des
# tests 1 et 2 sont celles de la RFC ; pour les trois autres, la signature est recoupée avec
# la bibliothèque (Ed25519 est déterministe, donc les deux doivent être identiques).
RFC_KEYS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
    ("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"),
]
RFC_FULL_VECTORS = [
    (RFC_KEYS[0], "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    (RFC_KEYS[1], "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]
RFC_MESSAGES = [b"", bytes.fromhex("72"), bytes.fromhex("af82"), None,
                hashlib.sha512(b"abc").digest()]    # TEST SHA(abc) : message = SHA-512("abc")

IDENTITY_ENC = (1).to_bytes(32, "little")             # y = 1, x = 0 : le point neutre
ORDER2_ENC = (P - 1).to_bytes(32, "little")           # y = -1, x = 0 : point d'ordre 2


@pytest.mark.parametrize("secret,public", RFC_KEYS)
def test_rfc8032_key_derivation(secret, public):
    assert eddsa.public_key_from_secret(bytes.fromhex(secret)).hex() == public


@pytest.mark.parametrize("keys,msg,sig", RFC_FULL_VECTORS)
def test_rfc8032_official_signatures(keys, msg, sig):
    secret, public = bytes.fromhex(keys[0]), bytes.fromhex(keys[1])
    msg, sig = bytes.fromhex(msg), bytes.fromhex(sig)
    assert eddsa.sign(secret, msg) == sig
    assert eddsa.verify(public, msg, sig)
    assert not eddsa.verify(public, msg + b"\x00", sig)


@pytest.mark.parametrize("index", [2, 3, 4])
def test_rfc8032_other_vectors_cross_checked_with_library(index):
    secret, public = (bytes.fromhex(x) for x in RFC_KEYS[index])
    msg = RFC_MESSAGES[index] if RFC_MESSAGES[index] is not None else bytes(range(256)) * 4
    sig = eddsa.sign(secret, msg)
    assert sig == Ed25519PrivateKey.from_private_bytes(secret).sign(msg)
    assert eddsa.verify(public, msg, sig)


# --- Courbe et groupe ------------------------------------------------------------------------------------

def test_curve_parameters():
    assert P == 2**255 - 19
    assert L == 2**252 + 27742317777372353535851937790883648493
    assert pow(2, P - 1, P) == 1 and pow(3, L - 1, L) == 1
    assert (eddsa.SQRT_M1 * eddsa.SQRT_M1) % P == P - 1
    assert eddsa.is_on_curve(eddsa.B) and eddsa.is_on_curve(eddsa.IDENTITY)
    assert eddsa.point_compress(eddsa.B).hex() == \
        "5866666666666666666666666666666666666666666666666666666666666666"
    assert eddsa.points_equal(eddsa.scalar_mult(L, eddsa.B), eddsa.IDENTITY)
    assert not eddsa.points_equal(eddsa.scalar_mult(L - 1, eddsa.B), eddsa.IDENTITY)
    assert eddsa.points_equal(eddsa.scalar_mult(L + 1, eddsa.B), eddsa.B)


def test_group_law():
    B = eddsa.B
    a, b, c = (eddsa.scalar_mult(k, B) for k in (5, 9, 14))
    assert eddsa.points_equal(eddsa.point_add(B, B), eddsa.scalar_mult(2, B))
    assert eddsa.points_equal(eddsa.point_add(B, eddsa.IDENTITY), B)
    assert eddsa.points_equal(eddsa.point_add(eddsa.IDENTITY, eddsa.IDENTITY), eddsa.IDENTITY)
    assert eddsa.points_equal(eddsa.point_add(a, eddsa.scalar_mult(9, B)), c)
    assert eddsa.points_equal(eddsa.point_add(a, b), eddsa.point_add(b, a))
    assert eddsa.points_equal(eddsa.point_add(eddsa.point_add(a, b), c),
                             eddsa.point_add(a, eddsa.point_add(b, c)))
    assert eddsa.points_equal(eddsa.point_add(a, eddsa.point_neg(a)), eddsa.IDENTITY)
    assert eddsa.points_equal(eddsa.scalar_mult(0, B), eddsa.IDENTITY)
    for k in (1, 2, 3, 12345, L - 1):
        assert eddsa.is_on_curve(eddsa.scalar_mult(k, B))


def test_scalar_mult_rejects_bad_scalars():
    for bad in (-1, 1.5, "1", None, True):
        with pytest.raises(EdDSAError):
            eddsa.scalar_mult(bad, eddsa.B)


def test_is_on_curve_rejects_garbage():
    assert not eddsa.is_on_curve((1, 2, 1, 2))
    assert not eddsa.is_on_curve((0, 0, 0, 0))                    # Z = 0
    assert not eddsa.is_on_curve("point")
    assert not eddsa.is_on_curve(None)
    assert not eddsa.is_on_curve((1.0, 1, 1, 1))
    x, y, z, t = eddsa.B
    assert not eddsa.is_on_curve((x, y, z, (t + 1) % P))          # T incohérent


def test_small_order_points():
    assert eddsa.is_small_order(eddsa.IDENTITY)
    order2 = eddsa.point_decompress(ORDER2_ENC)
    assert order2 is not None and eddsa.is_small_order(order2)
    assert not eddsa.is_small_order(eddsa.B)
    assert not eddsa.is_small_order(eddsa.scalar_mult(12345, eddsa.B))


# --- Encodages ---------------------------------------------------------------------------------------------

def test_compress_decompress_roundtrip_both_parities():
    seen_parities = set()
    for k in list(range(1, 12)) + [12345, L - 1]:
        p = eddsa.scalar_mult(k, eddsa.B)
        enc = eddsa.point_compress(p)
        assert len(enc) == 32
        seen_parities.add(enc[31] >> 7)
        assert eddsa.points_equal(eddsa.point_decompress(enc), p)
    assert seen_parities == {0, 1}                                # bit de signe testé à 0 et à 1


def test_decompress_rejects_invalid_encodings():
    assert eddsa.point_decompress(b"\x00" * 31) is None           # trop court
    assert eddsa.point_decompress(b"\x00" * 33) is None           # trop long
    assert eddsa.point_decompress("x" * 32) is None
    assert eddsa.point_decompress(None) is None
    assert eddsa.point_decompress(P.to_bytes(32, "little")) is None            # y = p (non canonique)
    assert eddsa.point_decompress((P + 1).to_bytes(32, "little")) is None      # y = p + 1 : non canonique
    assert eddsa.point_decompress(b"\xff" * 32) is None
    # x = 0 avec bit de signe à 1 : encodage interdit par la RFC
    assert eddsa.point_decompress((1 | (1 << 255)).to_bytes(32, "little")) is None
    # y sans racine carrée : il existe forcément de tels y parmi les petits entiers
    assert any(eddsa.point_decompress(y.to_bytes(32, "little")) is None for y in range(2, 40))


def test_decompression_flips_to_correct_x():
    p = eddsa.scalar_mult(7, eddsa.B)
    enc = bytearray(eddsa.point_compress(p))
    enc[31] ^= 0x80                                                # change la parité de x
    q = eddsa.point_decompress(bytes(enc))
    assert eddsa.points_equal(q, eddsa.point_neg(p))


# --- Clés ----------------------------------------------------------------------------------------------------

def test_clamping():
    a = eddsa.clamp_scalar(b"\xff" * 32)
    assert a % 8 == 0 and (a >> 254) & 1 == 1 and (a >> 255) == 0
    assert eddsa.clamp_scalar(b"\x00" * 32) == 1 << 254
    rng = random.Random(1)
    for _ in range(50):
        a = eddsa.clamp_scalar(bytes(rng.randrange(256) for _ in range(32)))
        assert a % 8 == 0 and 2**254 <= a < 2**255


def test_keygen():
    secret, pub = eddsa.generate_keypair()
    assert len(secret) == 32 and len(pub) == 32
    assert eddsa.public_key_from_secret(secret) == pub
    assert eddsa.generate_keypair()[0] != secret
    assert eddsa.point_decompress(pub) is not None


@pytest.mark.parametrize("bad", [b"short", b"x" * 33, b"", "a" * 32, None, 5, [0] * 32])
def test_invalid_secret_keys(bad):
    with pytest.raises(EdDSAError):
        eddsa.public_key_from_secret(bad)
    with pytest.raises(EdDSAError):
        eddsa.sign(bad, b"m")


# --- Signature et vérification ------------------------------------------------------------------------------------

def test_sign_verify_and_determinism():
    secret, pub = eddsa.generate_keypair()
    for msg in (b"", b"hello", "unicode é✓", b"\x00" * 1000, bytearray(b"ba")):
        sig = eddsa.sign(secret, msg)
        assert len(sig) == 64
        assert eddsa.verify(pub, msg, sig)
        assert sig == eddsa.sign(secret, msg)
    assert eddsa.sign(secret, b"a") != eddsa.sign(secret, b"b")


def test_matches_library_on_random_inputs():
    rng = random.Random(99)
    for _ in range(15):
        secret = bytes(rng.randrange(256) for _ in range(32))
        msg = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
        lib = Ed25519PrivateKey.from_private_bytes(secret)
        assert eddsa.sign(secret, msg) == lib.sign(msg)
        assert eddsa.public_key_from_secret(secret) == lib.public_key().public_bytes_raw()


def test_modified_message():
    secret, pub = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"montant: 100")
    assert not eddsa.verify(pub, b"montant: 900", sig)
    assert not eddsa.verify(pub, b"montant: 100 ", sig)
    assert not eddsa.verify(pub, b"", sig)


def test_wrong_public_keys():
    secret, pub = eddsa.generate_keypair()
    _, other = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"m")
    assert not eddsa.verify(other, b"m", sig)
    assert not eddsa.verify(b"\x00" * 32, b"m", sig)
    assert not eddsa.verify(pub[:31], b"m", sig)
    assert not eddsa.verify(pub + b"\x00", b"m", sig)
    assert not eddsa.verify(None, b"m", sig)
    assert not eddsa.verify("x" * 32, b"m", sig)
    assert not eddsa.verify(b"\xff" * 32, b"m", sig)             # encodage non décodable


def test_every_byte_of_signature_matters():
    secret, pub = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"m")
    for i in range(64):
        bad = bytearray(sig)
        bad[i] ^= 0x01
        assert not eddsa.verify(pub, b"m", bytes(bad)), f"octet {i}"
    for bit in range(8):                                          # tous les bits d'un octet de R et de S
        for i in (0, 33):
            bad = bytearray(sig)
            bad[i] ^= 1 << bit
            assert not eddsa.verify(pub, b"m", bytes(bad))


def test_malformed_signatures():
    secret, pub = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"m")
    for bad in (sig[:63], sig + b"\x00", b"", None, "x" * 64, 12345, b"\x00" * 64, b"\xff" * 64,
                sig[32:] + sig[:32]):
        assert eddsa.verify(pub, b"m", bad) is False
    assert eddsa.verify(pub, 123, sig) is False
    assert eddsa.verify(pub, None, sig) is False
    assert eddsa.verify(bytearray(pub), bytearray(b"m"), bytearray(sig))   # bytearray accepté


def test_s_range_malleability():
    secret, pub = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"m")
    S = int.from_bytes(sig[32:], "little")
    assert S < L
    for forged_S in (S + L, S + 2 * L, L, L + 1, 2**256 - 1):
        if forged_S < 2**256:
            forged = sig[:32] + forged_S.to_bytes(32, "little")
            assert not eddsa.verify(pub, b"m", forged), forged_S
    # Contrôle de sensibilité : sans contrôle S < L, S + L passerait l'équation avec cofacteur.
    left = eddsa.scalar_mult(8 * (S + L), eddsa.B)
    assert eddsa.points_equal(left, eddsa.scalar_mult(8 * S, eddsa.B))


def test_non_canonical_r_encoding_rejected():
    secret, pub = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"m")
    assert not eddsa.verify(pub, b"m", (P + 1).to_bytes(32, "little") + sig[32:])
    assert not eddsa.verify(pub, b"m", b"\xff" * 32 + sig[32:])


def test_small_order_public_key_forgery_is_blocked_in_strict_mode():
    """
    Avec A = neutre, R = neutre et S = 0, l'équation avec cofacteur est vérifiée pour TOUT
    message. Le mode strict (défaut) refuse ces clés/points d'ordre faible.
    """
    forged = IDENTITY_ENC + bytes(32)
    for msg in (b"n'importe quoi", b"", b"autre"):
        assert eddsa.verify(IDENTITY_ENC, msg, forged, strict=False) is True      # démonstration
        assert eddsa.verify(IDENTITY_ENC, msg, forged) is False                    # strict par défaut
    # Clé d'ordre 2 : mêmes protections
    forged2 = IDENTITY_ENC + bytes(32)
    assert eddsa.verify(ORDER2_ENC, b"m", forged2) is False
    # Point R d'ordre faible avec une vraie clé : rejeté en mode strict
    secret, pub = eddsa.generate_keypair()
    sig = eddsa.sign(secret, b"m")
    assert eddsa.verify(pub, b"m", IDENTITY_ENC + sig[32:]) is False


def test_strict_mode_accepts_all_honest_signatures():
    for _ in range(5):
        secret, pub = eddsa.generate_keypair()
        msg = bytes(random.Random().randrange(256) for _ in range(20))
        sig = eddsa.sign(secret, msg)
        assert eddsa.verify(pub, msg, sig, strict=True)
        assert eddsa.verify(pub, msg, sig, strict=False)


def test_sign_bad_inputs():
    secret, _ = eddsa.generate_keypair()
    for bad in (123, None, [1], 1.5):
        with pytest.raises(TypeError):
            eddsa.sign(secret, bad)


def test_signature_cannot_be_reused_for_other_key():
    s1, p1 = eddsa.generate_keypair()
    s2, p2 = eddsa.generate_keypair()
    sig1 = eddsa.sign(s1, b"m")
    assert eddsa.verify(p1, b"m", sig1) and not eddsa.verify(p2, b"m", sig1)


# --- Tests ajoutés après test de mutation : chaque contrôle doit être testé isolément -------------

ORDER4_ENC = bytes(32)            # y = 0 : x² = -1, point d'ordre 4
SMALL_ORDER_ENCODINGS = [IDENTITY_ENC, ORDER2_ENC, ORDER4_ENC]


@pytest.mark.parametrize("small", SMALL_ORDER_ENCODINGS)
def test_small_order_public_key_alone_is_rejected_in_strict_mode(small):
    """
    A d'ordre faible, R honnête : avec R = r·B et S = r, l'équation 8·S·B = 8·R + 8·k·A est vraie
    pour tout message car 8·A = O. Seul le contrôle sur A (et non sur R) bloque ce cas.
    """
    assert eddsa.is_small_order(eddsa.point_decompress(small))
    r = 123456789
    sig = eddsa.point_compress(eddsa.scalar_mult(r, eddsa.B)) + r.to_bytes(32, "little")
    for msg in (b"m", b"un autre message"):
        assert eddsa.verify(small, msg, sig, strict=False) is True       # démonstration du défaut RFC
        assert eddsa.verify(small, msg, sig) is False                    # strict par défaut


@pytest.mark.parametrize("small", SMALL_ORDER_ENCODINGS)
def test_small_order_r_alone_is_rejected_in_strict_mode(small):
    """
    R d'ordre faible, A honnête : le signataire peut choisir S = k·a mod L, de sorte que
    8·S·B = 8·k·A = 8·R + 8·k·A. Seul le contrôle sur R (et non sur A) bloque ce cas.
    """
    secret, pub = eddsa.generate_keypair()
    a, _ = eddsa.expand_secret(secret)
    msg = b"m"
    k = int.from_bytes(hashlib.sha512(small + pub + msg).digest(), "little") % L
    sig = small + ((k * a) % L).to_bytes(32, "little")
    assert eddsa.verify(pub, msg, sig, strict=False) is True
    assert eddsa.verify(pub, msg, sig) is False


def test_s_equal_to_l_is_rejected_even_when_the_equation_holds():
    """
    Avec A = R = neutre, l'équation est vraie pour S = 0 mais aussi pour S = L, 2L... (car L·B = O).
    Seul le contrôle S < L de la RFC 8032 (forme canonique de S) refuse S = L.
    """
    zero = IDENTITY_ENC + bytes(32)
    assert eddsa.verify(IDENTITY_ENC, b"m", zero, strict=False) is True
    for forged_S in (L, L + 1, 2 * L):
        sig = IDENTITY_ENC + forged_S.to_bytes(32, "little")
        assert eddsa.verify(IDENTITY_ENC, b"m", sig, strict=False) is False, forged_S
