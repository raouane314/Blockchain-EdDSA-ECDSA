"""Tests ECDSA (secp256k1, SHA-256, RFC 6979, low-S) de l'implémentation from scratch."""

import itertools
import random

import pytest

from crypto_layer import ecdsa
from crypto_layer import elliptic_curve as ec
from crypto_layer.ecdsa import ECDSAError, N
from crypto_layer.modular_arithmetic import mod_inv

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


@pytest.fixture(scope="module")
def keypair():
    return ecdsa.generate_keypair()


# --- Clés --------------------------------------------------------------------------------

def test_keygen_valid(keypair):
    d, q = keypair
    assert ecdsa.is_valid_private_key(d)
    assert ec.is_on_curve(q) and q is not ec.INFINITY
    assert q == ec.scalar_mult(d, ec.G)
    assert ecdsa.is_valid_public_key(q)
    assert ecdsa.is_valid_public_key(q, check_order=False)


def test_keys_are_random_and_in_range():
    keys = {ecdsa.generate_private_key() for _ in range(20)}
    assert len(keys) == 20
    assert all(1 <= k < N for k in keys)


@pytest.mark.parametrize("d", [0, -1, N, N + 1, 2**256, 1.5, "1", None, True, b"\x01"])
def test_invalid_private_keys(d):
    assert not ecdsa.is_valid_private_key(d)
    with pytest.raises(ECDSAError):
        ecdsa.public_key_from_private(d)
    with pytest.raises(ECDSAError):
        ecdsa.sign(d, "msg")
    with pytest.raises(ECDSAError):
        ecdsa.rfc6979_nonce(d, "msg")


def test_boundary_private_keys():
    assert ecdsa.public_key_from_private(1) == ec.G
    assert ecdsa.public_key_from_private(N - 1) == ec.point_neg(ec.G)
    for d in (1, 2, N - 1, N - 2):
        q = ecdsa.public_key_from_private(d)
        assert ecdsa.verify(q, "limite", ecdsa.sign(d, "limite"))


@pytest.mark.parametrize("q", [
    ec.INFINITY, (1, 1), (0, 0), "pub", None, (ec.G[0] + ec.P, ec.G[1]),
    (ec.G[0], ec.G[1] + 1), (-ec.G[0], ec.G[1]),
])
def test_invalid_public_keys(q):
    assert not ecdsa.is_valid_public_key(q)
    assert not ecdsa.is_valid_public_key(q, check_order=False)
    assert not ecdsa.verify(q, "m", (1, 1))
    with pytest.raises(ECDSAError):
        ecdsa.public_key_to_bytes(q)


def test_public_key_encoding_roundtrip(keypair):
    _, q = keypair
    for compressed, size in ((True, 33), (False, 65)):
        data = ecdsa.public_key_to_bytes(q, compressed)
        assert len(data) == size
        assert ecdsa.public_key_from_bytes(data) == q
    # Parité de y respectée pour les deux préfixes
    assert ecdsa.public_key_from_bytes(ecdsa.public_key_to_bytes(ec.G)) == ec.G
    neg_g = ec.point_neg(ec.G)
    assert ecdsa.public_key_from_bytes(ecdsa.public_key_to_bytes(neg_g)) == neg_g


@pytest.mark.parametrize("data", [
    b"", b"\x02" + b"\x00" * 31, b"\x04" + b"\x01" * 64, b"\x05" + b"\x00" * 32,
    b"\x02" + (ec.P).to_bytes(32, "big"), "texte", None, b"\x02" + (5).to_bytes(32, "big"),
])
def test_public_key_decoding_rejects_garbage(data):
    with pytest.raises(ECDSAError):
        ecdsa.public_key_from_bytes(data)


# --- RFC 6979 -------------------------------------------------------------------------------------

def test_rfc6979_official_vectors_p256():
    """RFC 6979 annexe A.2.5 (ECDSA P-256, SHA-256) : valide l'algorithme du nonce."""
    x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    assert ecdsa.rfc6979_nonce(x, "sample", P256_ORDER) == \
        0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    assert ecdsa.rfc6979_nonce(x, "test", P256_ORDER) == \
        0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0


def test_rfc6979_widely_used_secp256k1_vectors():
    assert ecdsa.rfc6979_nonce(1, "Satoshi Nakamoto") == \
        0x8F8A276C19F4149656B280621E358CCE24F5F52542772691EE69063B74F15D15
    assert ecdsa.rfc6979_nonce(
        1, "All those moments will be lost in time, like tears in rain. Time to die...") == \
        0x38AA22D72376B4DBC472E06C3BA403EE0A394DA63FC58D88686C611ABA98D6B3
    assert ecdsa.rfc6979_nonce(N - 1, "Satoshi Nakamoto") == \
        0x33A19B60E25FB6F4435AF53A3D42D493644827367E6453928554F43E49AA6F90


def test_rfc6979_nonce_properties(keypair):
    d, _ = keypair
    k = ecdsa.rfc6979_nonce(d, "a")
    assert k == ecdsa.rfc6979_nonce(d, "a")                      # déterministe
    assert k != ecdsa.rfc6979_nonce(d, "b")                      # dépend du message
    assert k != ecdsa.rfc6979_nonce(d + 1 if d + 1 < N else 1, "a")  # dépend de la clé
    assert 1 <= k < N
    assert k != ecdsa.rfc6979_nonce(d, "a ")                     # sensible au moindre octet


def test_rfc6979_candidates_are_distinct_and_in_range(keypair):
    d, _ = keypair
    cands = list(itertools.islice(ecdsa.rfc6979_candidates(d, "m"), 20))
    assert len(set(cands)) == 20
    assert all(1 <= k < N for k in cands)
    assert cands[0] == ecdsa.rfc6979_nonce(d, "m")


def test_sign_skips_degenerate_nonce_like_rfc6979(monkeypatch, keypair):
    """Si r = 0 pour le premier candidat, la RFC impose de passer au candidat suivant."""
    d, q = keypair
    first, second = itertools.islice(ecdsa.rfc6979_candidates(d, "m"), 2)
    real_mult = ec.base_mult
    calls = []

    def fake_mult(k):
        calls.append(k)
        return (0, 1) if len(calls) == 1 else real_mult(k)   # force r = 0 une seule fois

    monkeypatch.setattr(ecdsa.ec, "base_mult", fake_mult)
    r, s = ecdsa.sign(d, "m", low_s=False)
    monkeypatch.undo()
    assert calls[:2] == [first, second]
    e = ecdsa.hash_message("m")
    assert s == (mod_inv(second, N) * (e + r * d)) % N
    assert ecdsa.verify(q, "m", (r, s))


# --- Signature / vérification ---------------------------------------------------------------------

def test_known_signature_vector():
    r, s = ecdsa.sign(1, "Satoshi Nakamoto")
    assert r == 0x934B1EA10A4B3C1757E2B0C017D0B6143CE3C9A7E6A4A49860D7A6AB210EE3D8
    assert s == 0x2442CE9D2B916064108014783E923EC36B49743E2FFA1C4496F01A512AAFD9E5


def test_sign_verify_many_messages(keypair):
    d, q = keypair
    for msg in ("hello", "", "é à ü ✓", b"\x00\xff" * 100, bytearray(b"abc"), "x" * 100_000):
        assert ecdsa.verify(q, msg, ecdsa.sign(d, msg))


def test_str_and_bytes_messages_are_equivalent(keypair):
    d, q = keypair
    assert ecdsa.sign(d, "é") == ecdsa.sign(d, "é".encode("utf-8"))


def test_signature_is_deterministic(keypair):
    d, _ = keypair
    assert ecdsa.sign(d, "m") == ecdsa.sign(d, "m")
    assert ecdsa.sign(d, "m") != ecdsa.sign(d, "n")


def test_low_s_normalisation(keypair):
    d, q = keypair
    high_seen = False
    for i in range(30):
        msg = f"msg {i}"
        r, s = ecdsa.sign(d, msg)
        assert 1 <= s <= N // 2
        assert ecdsa.verify(q, msg, (r, s), require_low_s=True)
        # (r, n-s) est aussi mathématiquement valide, mais refusé si on exige low-S
        assert ecdsa.verify(q, msg, (r, N - s))
        assert not ecdsa.verify(q, msg, (r, N - s), require_low_s=True)
        _, s_raw = ecdsa.sign(d, msg, low_s=False)
        high_seen |= s_raw > N // 2
        assert s == min(s_raw, N - s_raw)
    assert high_seen          # sans normalisation, environ une signature sur deux est high-S


def test_nonce_never_reused_across_messages(keypair):
    d, _ = keypair
    rs = {ecdsa.sign(d, f"m{i}")[0] for i in range(15)}
    assert len(rs) == 15


def test_private_key_not_recoverable_from_two_signatures_sanity(keypair):
    """Si le nonce était réutilisé, d = (s1·m2... ) serait calculable ; ici k1 ≠ k2 : pas de fuite."""
    d, _ = keypair
    (r1, s1), (r2, s2) = ecdsa.sign(d, "A", low_s=False), ecdsa.sign(d, "B", low_s=False)
    assert r1 != r2
    e1, e2 = ecdsa.hash_message("A"), ecdsa.hash_message("B")
    # Formule d'attaque valable uniquement si r1 == r2 : elle ne doit PAS retrouver d ici.
    attempt = ((s1 * e2 - s2 * e1) * mod_inv((r1 * s2 - r2 * s1) % N, N)) % N
    assert attempt != d


def test_modified_message_rejected(keypair):
    d, q = keypair
    sig = ecdsa.sign(d, "montant: 100")
    assert ecdsa.verify(q, "montant: 100", sig)
    assert not ecdsa.verify(q, "montant: 900", sig)
    assert not ecdsa.verify(q, "montant: 100 ", sig)
    assert not ecdsa.verify(q, "Montant: 100", sig)
    assert ecdsa.verify_with_message(q, "montant: 100", sig) == "Signature valide"
    assert ecdsa.verify_with_message(q, "autre", sig) == "Signature invalide"


def test_wrong_public_key_rejected(keypair):
    d, q = keypair
    _, other_q = ecdsa.generate_keypair()
    sig = ecdsa.sign(d, "m")
    assert not ecdsa.verify(other_q, "m", sig)
    assert not ecdsa.verify(ec.point_neg(q), "m", sig)     # -Q : cas classique de substitution
    assert not ecdsa.verify(ec.G, "m", sig)
    assert not ecdsa.verify((1, 1), "m", sig)
    assert not ecdsa.verify(ec.INFINITY, "m", sig)
    assert not ecdsa.verify(None, "m", sig)


def test_every_bit_of_r_and_s_matters(keypair):
    """Falsification : inverser n'importe quel bit (échantillon) de r ou de s invalide la signature."""
    d, q = keypair
    r, s = ecdsa.sign(d, "m")
    rng = random.Random(5)
    for _ in range(25):
        bit = 1 << rng.randrange(0, 256)
        assert not ecdsa.verify(q, "m", ((r ^ bit) % N or 1, s))
        assert not ecdsa.verify(q, "m", (r, (s ^ bit) % N or 1))
    assert not ecdsa.verify(q, "m", (s, r))
    assert not ecdsa.verify(q, "m", (r, (s + 1) % N))
    assert not ecdsa.verify(q, "m", ((r + 1) % N, s))


@pytest.mark.parametrize("sig", [
    (0, 1), (1, 0), (0, 0), (N, 1), (1, N), (-1, 5), (5, -1), (N + 7, 5), (5, N + 7),
    (2**256, 1), (1.0, 2), ("1", "2"), (None, None), (1,), (1, 2, 3), "sig", None, 5, (True, True),
    (), [], {"r": 1, "s": 1}, b"\x01" * 64,
])
def test_malformed_signatures_return_false(keypair, sig):
    _, q = keypair
    assert ecdsa.verify(q, "m", sig) is False


def test_verification_with_point_at_infinity_result(keypair):
    """Signature construite pour que u1·G + u2·Q = O : elle doit être rejetée."""
    d, q = keypair
    e = ecdsa.hash_message("m")
    r = (-e * mod_inv(d, N)) % N          # e + r·d ≡ 0 (mod n)  =>  R = O
    assert r != 0
    assert not ecdsa.verify(q, "m", (r, 1))
    assert not ecdsa.verify(q, "m", (r, 12345))


def test_verify_never_raises_on_bad_message(keypair):
    _, q = keypair
    assert ecdsa.verify(q, 12345, (1, 1)) is False
    assert ecdsa.verify(q, None, (1, 1)) is False


def test_sign_rejects_bad_message_type(keypair):
    d, _ = keypair
    with pytest.raises(TypeError):
        ecdsa.sign(d, 123)
    with pytest.raises(TypeError):
        ecdsa.sign(d, None)


def test_signature_cannot_be_reused_for_other_key_or_message():
    d1, q1 = ecdsa.generate_keypair()
    d2, q2 = ecdsa.generate_keypair()
    sig1 = ecdsa.sign(d1, "m")
    sig2 = ecdsa.sign(d2, "m")
    assert ecdsa.verify(q1, "m", sig1) and ecdsa.verify(q2, "m", sig2)
    assert not ecdsa.verify(q1, "m", sig2) and not ecdsa.verify(q2, "m", sig1)


# --- Encodages de signature -------------------------------------------------------------------------

def test_compact_roundtrip(keypair):
    d, _ = keypair
    sig = ecdsa.sign(d, "m")
    data = ecdsa.signature_to_bytes(sig)
    assert len(data) == 64
    assert ecdsa.signature_from_bytes(data) == sig
    for bad in (b"\x00" * 63, b"\x00" * 65, "x" * 64, None):
        with pytest.raises(ECDSAError):
            ecdsa.signature_from_bytes(bad)
    with pytest.raises(ECDSAError):
        ecdsa.signature_to_bytes((-1, 5))
    with pytest.raises(ECDSAError):
        ecdsa.signature_to_bytes((2**256, 5))


def test_der_roundtrip_and_sizes():
    rng = random.Random(3)
    sizes = set()
    for _ in range(200):
        r, s = rng.randrange(1, N), rng.randrange(1, N)
        der = ecdsa.signature_to_der((r, s))
        assert ecdsa.signature_from_der(der) == (r, s)
        sizes.add(len(der))
    assert sizes <= {68, 69, 70, 71, 72}
    assert {70, 71, 72} <= sizes
    assert ecdsa.signature_to_der((1, 1)) == bytes.fromhex("3006020101020101")
    assert ecdsa.signature_to_der((0x80, 0x7F)) == bytes.fromhex("3007020200800201" "7f")


@pytest.mark.parametrize("bad", [
    "", "30", "3006020101020101ff",                     # vide, tronquée, octets en trop
    "3005020101020101",                                  # longueur de séquence fausse
    "3106020101020101",                                  # mauvais tag de séquence
    "3006030101020101",                                  # mauvais tag d'entier
    "3006020181020101",                                  # entier négatif
    "300702020001020101",                                # zéro superflu (00 01)
    "3006020001020101"[:-2],                             # tronquée
    "3008020001020201" "00",                             # entier de longueur 0 avec corps
    "30060280" "0101" "0101",                            # longueur longue interdite
])
def test_der_decoder_is_strict(bad):
    with pytest.raises(ECDSAError):
        ecdsa.signature_from_der(bytes.fromhex(bad) if all(c in "0123456789abcdef" for c in bad)
                                 else bad)


def test_der_decoder_rejects_non_bytes():
    with pytest.raises(ECDSAError):
        ecdsa.signature_from_der("3006020101020101")


# --- Tests ajoutés après test de mutation : chaque contrôle doit être testé isolément -------------

def test_values_congruent_mod_n_but_out_of_range_are_rejected(keypair):
    """
    (r, s + n) et (r + n, s) sont congrus mod n à une signature valide, mais hors de [1, n-1] :
    l'équation seule les accepterait. Le contrôle explicite des bornes est donc indispensable
    (anti-malléabilité : sinon une même signature aurait plusieurs encodages).
    """
    d, q = keypair
    r, s = ecdsa.sign(d, "m")
    assert ecdsa.verify(q, "m", (r, s))
    assert not ecdsa.verify(q, "m", (r, s + N))
    assert not ecdsa.verify(q, "m", (r + N, s))
    assert not ecdsa.verify(q, "m", (r + N, s + N))
    assert not ecdsa.verify(q, "m", (r, s - N))
    assert not ecdsa.verify(q, "m", (r - N, s))


def test_point_at_infinity_as_public_key_cannot_forge_signatures():
    """
    Avec Q = O, la signature (x(e·G), 1) satisfait u1·G + u2·Q = e·G pour N'IMPORTE quel message.
    Seule la validation de la clé publique (Q ≠ O) empêche cette falsification universelle.
    """
    for msg in ("premier message", "second message", ""):
        e = ecdsa.hash_message(msg) % N
        forged = (ec.scalar_mult(e, ec.G)[0] % N, 1)
        # l'équation de vérification est bien satisfaite avec Q = O ...
        point = ec.point_add(ec.scalar_mult(e, ec.G), ec.scalar_mult(forged[0], ec.INFINITY))
        assert point[0] % N == forged[0]
        # ... mais la vérification doit refuser cette clé publique
        assert ecdsa.verify(ec.INFINITY, msg, forged) is False
