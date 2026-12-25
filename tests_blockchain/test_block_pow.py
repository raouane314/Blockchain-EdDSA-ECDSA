"""Tests des blocs, du Genesis et de la Proof of Work."""

import pytest

from blockchain import (Block, InvalidBlockError, MiningError, Wallet, mine, verify_proof_of_work)
from blockchain import merkle_tree
from blockchain.proof_of_work import MAX_DIFFICULTY, meets_difficulty, validate_difficulty
from blockchain.utils import ZERO_HASH

from conftest import TS0

ADDR_A, ADDR_B = "aa" * 32, "bb" * 32


@pytest.fixture(scope="module")
def two_txs(alice, bob):
    return [alice.create_transaction(bob.address, 5, 0, timestamp=TS0),
            bob.create_transaction(alice.address, 2, 0, timestamp=TS0)]


def new_block(txs, difficulty=2, index=1, previous=None, ts=TS0 + 10):
    return Block(index, ts, txs, previous or "ab" * 32, difficulty)


# --- Genesis ------------------------------------------------------------------------------------------------

def test_genesis_block():
    g = Block.genesis({ADDR_A: 10, ADDR_B: 5}, timestamp=TS0)
    assert g.index == 0 and g.previous_hash == ZERO_HASH and g.transactions == []
    assert g.difficulty == 0 and g.nonce == 0 and g.allocations == {ADDR_A: 10, ADDR_B: 5}
    assert g.merkle_root == merkle_tree.empty_root()
    assert g.hash == g.compute_hash() and g.verify_integrity()


def test_genesis_hash_commits_to_allocations():
    a = Block.genesis({ADDR_A: 10}, TS0)
    assert a.hash == Block.genesis({ADDR_A: 10}, TS0).hash                  # déterministe
    assert a.hash != Block.genesis({ADDR_A: 11}, TS0).hash                  # montant
    assert a.hash != Block.genesis({ADDR_B: 10}, TS0).hash                  # adresse
    assert a.hash != Block.genesis({ADDR_A: 10, ADDR_B: 1}, TS0).hash       # compte supplémentaire
    assert a.hash != Block.genesis({ADDR_A: 10}, TS0 + 1).hash


@pytest.mark.parametrize("bad", [None, [], {"zz": 5}, {ADDR_A: 0}, {ADDR_A: -1}, {ADDR_A: 1.5}, {ADDR_A: True},
                                 {ADDR_A.upper(): 5}, {ADDR_A: 2**63}, {5: 5}])
def test_invalid_allocations_rejected(bad):
    with pytest.raises(InvalidBlockError):
        Block.genesis(bad, TS0)


# --- Hash et en-tête --------------------------------------------------------------------------------------------

def test_hash_is_deterministic_and_covers_every_header_field(two_txs):
    b = new_block(two_txs)
    assert b.hash == new_block(two_txs).hash == b.compute_hash()
    assert len(b.hash) == 64
    for field, value in [("index", 2), ("timestamp", TS0 + 11), ("previous_hash", "cd" * 32),
                         ("merkle_root", "ef" * 32), ("nonce", 1), ("difficulty", 3)]:
        c = new_block(two_txs)
        setattr(c, field, value)
        assert c.compute_hash() != b.hash, field


def test_hash_field_itself_is_not_hashed(two_txs):
    b = new_block(two_txs)
    original = b.compute_hash()
    b.hash = "00" * 32
    assert b.compute_hash() == original


def test_merkle_root_computed_from_transactions(two_txs):
    b = new_block(two_txs)
    assert b.merkle_root == merkle_tree.merkle_root([t.tx_id for t in two_txs])
    assert b.merkle_root == b.compute_merkle_root()
    assert new_block(list(reversed(two_txs))).merkle_root != b.merkle_root      # l'ordre compte


def test_block_links_to_previous_hash(two_txs):
    g = Block.genesis({ADDR_A: 10}, TS0)
    b = Block(1, TS0 + 1, two_txs, g.hash, 1)
    assert b.previous_hash == g.hash


def test_header_does_not_contain_transactions_but_depends_on_them(two_txs, alice, bob):
    b1 = new_block(two_txs)
    other = [alice.create_transaction(bob.address, 6, 0, timestamp=TS0), two_txs[1]]
    b2 = new_block(other)
    assert "transactions" not in b1.header_fields()
    assert b1.hash != b2.hash and b1.merkle_root != b2.merkle_root


# --- Contrôles d'intégrité -----------------------------------------------------------------------------------------

def test_intact_mined_block_passes_all_checks(two_txs):
    b = new_block(two_txs)
    mine(b)
    b.check_integrity()
    assert b.verify_integrity()


def test_block_with_incorrect_hash_detected(two_txs):
    b = new_block(two_txs)
    mine(b)
    b.hash = "0" * 2 + "ab" * 31                       # commence par des zéros mais n'est pas le vrai hash
    with pytest.raises(InvalidBlockError, match="hash"):
        b.check_hash()
    assert not b.verify_integrity() and not verify_proof_of_work(b)


def test_block_field_modified_after_mining_changes_hash_check(two_txs):
    for field, value in [("timestamp", TS0 + 99), ("index", 7), ("previous_hash", "cd" * 32), ("nonce", 123456)]:
        b = new_block(two_txs)
        mine(b)
        setattr(b, field, value)
        assert not b.verify_integrity(), field


def test_block_with_invalid_proof_of_work_detected(two_txs):
    b = new_block(two_txs, difficulty=3)
    # on cherche un nonce dont le hash NE satisfait PAS la difficulté, et on enregistre ce hash (cohérent)
    b.nonce = 0
    while meets_difficulty(b.compute_hash(), 3):
        b.nonce += 1
    b.hash = b.compute_hash()
    b.check_hash()                                      # le hash est cohérent...
    with pytest.raises(InvalidBlockError, match="preuve de travail"):
        b.check_proof_of_work()                         # ...mais la preuve de travail est fausse
    assert not verify_proof_of_work(b)


def test_merkle_root_mismatch_detected(two_txs):
    b = new_block(two_txs)
    b.merkle_root = "12" * 32
    mine(b)                                             # hash et PoW cohérents avec la racine falsifiée
    b.check_hash()
    b.check_proof_of_work()
    with pytest.raises(InvalidBlockError, match="Merkle"):
        b.check_merkle_root()


def test_transaction_modified_inside_block_detected(two_txs, alice, bob):
    txs = [alice.create_transaction(bob.address, 5, 0, timestamp=TS0), two_txs[1]]
    b = new_block(txs)
    mine(b)
    assert b.verify_integrity()
    b.transactions[0].amount = 500
    with pytest.raises(InvalidBlockError, match="Merkle"):
        b.check_merkle_root()
    # même si l'attaquant recalcule la racine et re-mine, la signature trahit la modification
    b.merkle_root = b.compute_merkle_root()
    mine(b)
    b.check_hash(), b.check_proof_of_work(), b.check_merkle_root()
    with pytest.raises(InvalidBlockError, match="signature"):
        b.check_transactions()
    assert b.verify_integrity(verify_signatures=False) is True       # sans contrôle des signatures, il passerait


def test_duplicate_transaction_in_block_detected(two_txs):
    b = new_block([two_txs[0], two_txs[0]])
    mine(b)
    with pytest.raises(InvalidBlockError, match="dupliquée"):
        b.check_transactions()


@pytest.mark.parametrize("field,value", [
    ("index", -1), ("index", 1.0), ("index", True), ("timestamp", -5), ("timestamp", "x"), ("nonce", -1),
    ("nonce", 1.5), ("difficulty", -1), ("difficulty", MAX_DIFFICULTY + 1), ("difficulty", True),
    ("previous_hash", "short"), ("previous_hash", "AB" * 32), ("merkle_root", None), ("hash", 5),
    ("transactions", "tx"), ("transactions", [object()]), ("allocations", {"x": 1}),
])
def test_structure_check_rejects_malformed_fields(two_txs, field, value):
    b = new_block(two_txs)
    setattr(b, field, value)
    with pytest.raises(InvalidBlockError):
        b.check_structure()
    assert b.verify_integrity() is False


# --- Proof of Work ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("difficulty", [0, 1, 2, 3])
def test_mining_finds_hash_with_required_zeros(two_txs, difficulty):
    b = new_block(two_txs, difficulty=difficulty)
    result = mine(b)
    assert b.hash.startswith("0" * difficulty) and b.hash == b.compute_hash() == result.hash
    assert b.nonce == result.nonce and result.attempts == result.nonce + 1
    assert result.elapsed >= 0 and result.hash_rate >= 0
    assert verify_proof_of_work(b)


def test_difficulty_zero_needs_a_single_attempt(two_txs):
    assert mine(new_block(two_txs, difficulty=0)).attempts == 1


def test_mining_returns_the_smallest_valid_nonce(two_txs):
    b = new_block(two_txs, difficulty=2)
    result = mine(b)
    for nonce in range(result.nonce):
        b.nonce = nonce
        assert not meets_difficulty(b.compute_hash(), 2)


def test_higher_difficulty_means_more_work_on_average(two_txs):
    low = sum(mine(new_block(two_txs, 1, ts=TS0 + i)).attempts for i in range(15))
    high = sum(mine(new_block(two_txs, 3, ts=TS0 + i)).attempts for i in range(15))
    assert high > low


def test_mining_attempt_limit(two_txs):
    b = new_block(two_txs, difficulty=6)
    with pytest.raises(MiningError, match="tentatives"):
        mine(b, max_attempts=50)
    for bad in (0, -1, 1.5, True):
        with pytest.raises(MiningError):
            mine(new_block(two_txs, 1), max_attempts=bad)


@pytest.mark.parametrize("difficulty", [-1, MAX_DIFFICULTY + 1, 1.5, "2", None, True])
def test_invalid_difficulty_rejected(two_txs, difficulty):
    with pytest.raises(MiningError):
        validate_difficulty(difficulty)
    with pytest.raises(MiningError):
        meets_difficulty("00" * 32, difficulty)


def test_meets_difficulty_rules():
    assert meets_difficulty("00ab" + "cd" * 30, 2) and not meets_difficulty("0aab" + "cd" * 30, 2)
    assert meets_difficulty("ab" * 32, 0)
    assert not meets_difficulty("00" * 31, 1)             # trop court
    assert not meets_difficulty("00" * 31 + "0G", 1)      # pas de l'hexadécimal
    assert not meets_difficulty("0" * 63 + "A", 1)       # majuscules refusées (représentation unique)
    assert meets_difficulty("0" * 64, MAX_DIFFICULTY)
    assert not meets_difficulty("0" + "f" * 63, 2)        # un seul zéro initial ne suffit pas pour 2


def test_verify_pow_recomputes_hash_and_does_not_trust_stored_value(two_txs):
    b = new_block(two_txs, difficulty=2)
    mine(b)
    assert verify_proof_of_work(b)
    b.nonce += 1                                           # le hash enregistré n'est plus celui du bloc
    assert not verify_proof_of_work(b)
    b.hash = "00" + "ff" * 31                              # hash « joli » mais faux
    assert not verify_proof_of_work(b)


# --- Sérialisation d'un bloc ----------------------------------------------------------------------------------------------

def test_block_dict_roundtrip(two_txs):
    b = new_block(two_txs)
    mine(b)
    back = Block.from_dict(b.to_dict())
    assert back.hash == b.hash and back.transactions == b.transactions and back.verify_integrity()


def test_block_from_dict_does_not_recompute_hash(two_txs):
    b = new_block(two_txs)
    mine(b)
    data = b.to_dict()
    data["timestamp"] += 1
    assert Block.from_dict(data).verify_integrity() is False          # incohérence détectée à la validation


@pytest.mark.parametrize("mutate", [lambda d: d.update(extra=1), lambda d: d.pop("hash"), lambda d: d.update(hash=None),
                                    lambda d: d.update(merkle_root=None), lambda d: d.update(transactions="x")])
def test_block_from_dict_is_strict(two_txs, mutate):
    b = new_block(two_txs)
    mine(b)
    data = b.to_dict()
    mutate(data)
    with pytest.raises(InvalidBlockError):
        Block.from_dict(data)
    with pytest.raises(InvalidBlockError):
        Block.from_dict("not a dict")


def test_block_dict_contains_no_private_key(alice, bob, two_txs):
    import json
    b = new_block(two_txs)
    mine(b)
    blob = json.dumps(b.to_dict())
    assert format(alice._private_key, "064x") not in blob and bob._private_key.hex() not in blob
