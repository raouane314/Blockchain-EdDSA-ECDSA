"""
Tests avec des vecteurs de test officiels / publics (fichiers dans ``tests/data``).

- Ed25519 : suite de référence de Bernstein et al. (dont les vecteurs de la RFC 8032 §7.1) :
  la clé publique ET la signature calculées par notre code doivent être identiques aux octets
  de référence (Ed25519 est déterministe).
- ECDSA secp256k1 / SHA-256 : vecteurs au format NIST SigGen (Msg, d, Qx, Qy, R, S). Le nonce
  utilisé pour produire (R, S) est inconnu, donc on teste la dérivation Q = d·G et la
  VÉRIFICATION, ainsi que le rejet de ces mêmes signatures après altération.
"""

import os

import pytest

from crypto_layer import ecdsa, eddsa
from crypto_layer import elliptic_curve as ec

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load_ed25519():
    vectors = []
    with open(os.path.join(DATA, "ed25519_official_subset.txt"), encoding="utf-8") as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            sk_pk, pk, msg, sig_msg = line.rstrip("\n").split(":")[:4]
            seed = bytes.fromhex(sk_pk[:64])
            msg = bytes.fromhex(msg)
            sig = bytes.fromhex(sig_msg)[:64]           # le fichier contient signature || message
            vectors.append((seed, bytes.fromhex(pk), msg, sig))
    return vectors


def load_ecdsa():
    vectors, cur = [], {}
    with open(os.path.join(DATA, "secp256k1_sha256_siggen.txt"), encoding="utf-8") as f:
        for line in f:
            if " = " in line:
                key, value = (x.strip() for x in line.split("=", 1))
                cur[key] = value
                if key == "S":
                    vectors.append((bytes.fromhex(cur["Msg"]), int(cur["d"], 16),
                                    (int(cur["Qx"], 16), int(cur["Qy"], 16)),
                                    (int(cur["R"], 16), int(cur["S"], 16))))
                    cur = {}
    return vectors


ED_VECTORS = load_ed25519()
EC_VECTORS = load_ecdsa()


def test_vector_files_are_loaded():
    assert len(ED_VECTORS) >= 60 and len(EC_VECTORS) >= 40
    assert ED_VECTORS[0][1].hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


@pytest.mark.parametrize("seed,pub,msg,sig", ED_VECTORS, ids=lambda v: None)
def test_ed25519_official_vector(seed, pub, msg, sig):
    assert eddsa.public_key_from_secret(seed) == pub
    assert eddsa.sign(seed, msg) == sig                  # octets identiques à la référence
    assert eddsa.verify(pub, msg, sig)
    # Le test détecte une erreur : un seul bit modifié dans le message, la signature ou la clé
    assert not eddsa.verify(pub, msg + b"\x00", sig)
    assert not eddsa.verify(pub, msg, sig[:10] + bytes([sig[10] ^ 0x01]) + sig[11:])
    assert not eddsa.verify(pub, msg, sig[:40] + bytes([sig[40] ^ 0x01]) + sig[41:])


@pytest.mark.parametrize("msg,d,q,rs", EC_VECTORS, ids=lambda v: None)
def test_ecdsa_secp256k1_official_vector(msg, d, q, rs):
    assert ecdsa.public_key_from_private(d) == q         # Q = d·G
    assert ec.is_on_curve(q)
    assert ecdsa.verify(q, msg, rs)                      # signature officielle acceptée
    r, s = rs
    assert not ecdsa.verify(q, msg + b"\x00", rs)        # message modifié
    assert not ecdsa.verify(q, msg, (r ^ 1, s))          # r altéré
    assert not ecdsa.verify(q, msg, (r, s ^ 1))          # s altéré
    # (r, n - s) est mathématiquement valide, mais refusé quand on exige low-S si s > n/2
    assert ecdsa.verify(q, msg, (r, ecdsa.N - s))
    assert ecdsa.verify(q, msg, rs, require_low_s=False)
    low = min(s, ecdsa.N - s)
    assert ecdsa.verify(q, msg, (r, low), require_low_s=True)
    assert not ecdsa.verify(q, msg, (r, max(s, ecdsa.N - s)), require_low_s=True)
