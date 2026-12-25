"""Tests de l'arbre de Merkle : racine, convention des nombres impairs, preuves d'inclusion."""

import hashlib
import math
import random

import pytest

from blockchain import MerkleTree, merkle_proof, merkle_root, verify_merkle_proof
from blockchain import merkle_tree as mt


def h(data):
    return hashlib.sha256(data).digest()


def fake_ids(n, seed=0):
    rng = random.Random(seed)
    return [rng.randbytes(32).hex() for _ in range(n)]


def reference_root(tx_ids):
    """Implémentation indépendante, récursive, écrite directement avec hashlib."""
    if not tx_ids:
        return h(b"").hex()
    level = [h(b"\x00" + bytes.fromhex(t)) for t in tx_ids]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])                      # convention : duplication du dernier
        level = [h(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0].hex()


# --- Racine ----------------------------------------------------------------------------------------

def test_empty_root_convention():
    assert merkle_root([]) == hashlib.sha256(b"").hexdigest()


def test_single_transaction_root_is_its_leaf_hash():
    tx = fake_ids(1)[0]
    assert merkle_root([tx]) == h(b"\x00" + bytes.fromhex(tx)).hex()


def test_two_transactions_root_by_hand():
    a, b = fake_ids(2)
    la, lb = h(b"\x00" + bytes.fromhex(a)), h(b"\x00" + bytes.fromhex(b))
    assert merkle_root([a, b]) == h(b"\x01" + la + lb).hex()


def test_odd_count_duplicates_last_hash_by_hand():
    a, b, c = fake_ids(3)
    la, lb, lc = (h(b"\x00" + bytes.fromhex(x)) for x in (a, b, c))
    left = h(b"\x01" + la + lb)
    right = h(b"\x01" + lc + lc)                         # le dernier est apparié avec lui-même
    assert merkle_root([a, b, c]) == h(b"\x01" + left + right).hex()


@pytest.mark.parametrize("n", list(range(0, 18)) + [31, 32, 33])
def test_root_matches_independent_implementation(n):
    ids = fake_ids(n, seed=n)
    assert merkle_root(ids) == reference_root(ids)
    assert MerkleTree(ids).root == reference_root(ids)


def test_root_is_deterministic_and_order_sensitive():
    ids = fake_ids(5)
    assert merkle_root(ids) == merkle_root(list(ids))
    assert merkle_root(ids) != merkle_root(list(reversed(ids)))
    swapped = [ids[1], ids[0]] + ids[2:]
    assert merkle_root(ids) != merkle_root(swapped)


def test_any_modification_changes_root():
    ids = fake_ids(6)
    root = merkle_root(ids)
    for i in range(len(ids)):
        changed = list(ids)
        changed[i] = fake_ids(1, seed=99 + i)[0]
        assert merkle_root(changed) != root
    assert merkle_root(ids + fake_ids(1, seed=7)) != root     # ajout
    assert merkle_root(ids[:-1]) != root                       # retrait


def test_leaf_and_node_domains_are_separated():
    a, b = fake_ids(2)
    la, lb = mt.leaf_hash(a), mt.leaf_hash(b)
    assert la != h(bytes.fromhex(a)).hex()                     # préfixe 0x00 bien appliqué
    assert mt.node_hash(la, lb) != h(bytes.fromhex(la) + bytes.fromhex(lb)).hex()   # préfixe 0x01


def test_known_weakness_of_duplication_is_documented_and_real():
    """[a,b,c] et [a,b,c,c] ont la même racine (CVE-2012-2459) : la blockchain doit donc rejeter les doublons."""
    a, b, c = fake_ids(3)
    assert merkle_root([a, b, c]) == merkle_root([a, b, c, c])


def test_levels_structure():
    ids = fake_ids(5)
    levels = MerkleTree(ids).levels
    assert [len(level) for level in levels] == [5, 3, 2, 1]
    assert levels[-1] == [MerkleTree(ids).root]


@pytest.mark.parametrize("bad", ["", "zz" * 32, "AB" * 32, "ab" * 31, "ab" * 33, None, 12, b"ab" * 32])
def test_invalid_leaf_identifiers_rejected(bad):
    with pytest.raises(ValueError):
        merkle_root([bad])


# --- Preuves d'inclusion ------------------------------------------------------------------------------

@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17])
def test_every_proof_verifies(n):
    ids = fake_ids(n, seed=100 + n)
    root = merkle_root(ids)
    for i, tx in enumerate(ids):
        proof = merkle_proof(ids, i)
        assert verify_merkle_proof(tx, proof, root), (n, i)
        assert len(proof) == (math.ceil(math.log2(n)) if n > 1 else 0)


def test_proof_rejected_for_wrong_transaction_or_root():
    ids = fake_ids(6)
    root = merkle_root(ids)
    proof = merkle_proof(ids, 2)
    assert verify_merkle_proof(ids[2], proof, root)
    assert not verify_merkle_proof(ids[3], proof, root)                       # autre transaction
    assert not verify_merkle_proof(fake_ids(1, seed=5)[0], proof, root)       # transaction étrangère
    assert not verify_merkle_proof(ids[2], proof, merkle_root(ids[:-1]))      # autre racine
    assert not verify_merkle_proof(ids[2], proof, "00" * 32)


def test_tampered_proof_rejected():
    ids = fake_ids(8)
    root = merkle_root(ids)
    proof = merkle_proof(ids, 5)
    for i in range(len(proof)):
        sibling, side = proof[i]
        bad_sibling = list(proof)
        bad_sibling[i] = (("00" if sibling[:2] != "00" else "11") + sibling[2:], side)
        assert not verify_merkle_proof(ids[5], bad_sibling, root)
        flipped = list(proof)
        flipped[i] = (sibling, mt.LEFT if side == mt.RIGHT else mt.RIGHT)
        assert not verify_merkle_proof(ids[5], flipped, root)
    assert not verify_merkle_proof(ids[5], proof[:-1], root)                  # preuve tronquée
    assert not verify_merkle_proof(ids[5], proof + proof[:1], root)           # preuve rallongée
    assert not verify_merkle_proof(ids[5], list(reversed(proof)), root)


@pytest.mark.parametrize("proof", [None, 5, [("zz", "left")], [("ab" * 32, "up")], [("ab" * 32,)],
                                   ["notatuple"], [(None, "left")], [("AB" * 32, "left")]])
def test_malformed_proofs_return_false_without_exception(proof):
    ids = fake_ids(4)
    assert verify_merkle_proof(ids[0], proof, merkle_root(ids)) is False


def test_proof_with_malformed_arguments():
    ids = fake_ids(4)
    root = merkle_root(ids)
    proof = merkle_proof(ids, 0)
    assert verify_merkle_proof("zz", proof, root) is False
    assert verify_merkle_proof(ids[0], proof, "zz") is False
    assert verify_merkle_proof(ids[0], proof, None) is False


def test_last_node_of_odd_level_proves_with_itself_as_sibling():
    ids = fake_ids(3)
    proof = merkle_proof(ids, 2)
    assert proof[0][0] == mt.leaf_hash(ids[2]) and proof[0][1] == mt.RIGHT    # dupliqué
    assert verify_merkle_proof(ids[2], proof, merkle_root(ids))


def test_proof_argument_errors():
    ids = fake_ids(3)
    for bad_index in (-1, 3, 100, 1.0, "0", True, None):
        with pytest.raises(IndexError):
            merkle_proof(ids, bad_index)
    with pytest.raises(ValueError):
        merkle_proof([], 0)


def test_merkle_tree_class():
    ids = fake_ids(5)
    tree = MerkleTree(ids)
    assert tree.root == merkle_root(ids)
    for i, tx in enumerate(ids):
        assert tree.verify(tx, tree.proof(i))
    assert not tree.verify(ids[0], tree.proof(1))
