"""
Tests de la blockchain : mempool, minage, validation de blocs (les 11 contrôles), atomicité,
modification d'anciens blocs, sauvegarde/chargement.
"""

import json

import pytest

from blockchain import (Block, Blockchain, BlockchainError, InvalidBlockError, InvalidChainError,
                        InvalidTransactionError, MiningError, Transaction, mine)
from blockchain.utils import ZERO_HASH

from conftest import TS0, forge_block, snapshot


def tx_a_to_b(alice, bob, amount=10, nonce=0, ts=TS0 + 1):
    return alice.create_transaction(bob.address, amount, nonce, timestamp=ts)


# --- Création, Genesis, soldes --------------------------------------------------------------------------------

def test_creation_and_genesis(bc, alice, bob, carol, dave):
    assert len(bc.chain) == 1 and bc.last_block.index == 0 and bc.mempool == []
    assert bc.chain[0].previous_hash == ZERO_HASH and bc.genesis_hash == bc.chain[0].hash
    assert [bc.get_balance(w.address) for w in (alice, bob, carol, dave)] == [100, 80, 50, 0]
    assert bc.total_supply() == 230 and bc.is_valid() and bc.validation_error() is None


def test_nonce_convention_starts_at_zero(bc, alice, dave):
    assert bc.get_nonce(alice.address) == 0 and bc.get_nonce(dave.address) == 0
    with pytest.raises(InvalidTransactionError, match="attendu 0"):
        bc.add_transaction(alice.create_transaction(dave.address, 1, 1, timestamp=TS0))   # nonce 1 sans nonce 0
    bc.add_transaction(alice.create_transaction(dave.address, 1, 0, timestamp=TS0))       # le premier nonce valide est 0


@pytest.mark.parametrize("difficulty", [0, -1, 65, 1.5, "2", None, True])
def test_invalid_chain_difficulty(alice, difficulty):
    with pytest.raises(BlockchainError):
        Blockchain({alice.address: 1}, difficulty=difficulty)


def test_invalid_allocations_and_limits(alice):
    with pytest.raises(BlockchainError):
        Blockchain({"nope": 5})
    with pytest.raises(BlockchainError):
        Blockchain({alice.address: 0})
    for bad in (0, -1, 1.5, True):
        with pytest.raises(BlockchainError):
            Blockchain({alice.address: 5}, max_transactions_per_block=bad)


def test_balances_are_derived_not_assignable(bc, alice):
    snapshot_balances = bc.get_balances()
    snapshot_balances[alice.address] = 10**9                       # copie : sans effet sur la chaîne
    assert bc.get_balance(alice.address) == 100
    assert not hasattr(bc, "balances")                             # aucun attribut public modifiable « balances »


# --- Mempool -----------------------------------------------------------------------------------------------------------

def test_add_valid_transaction_to_mempool(bc, alice, bob):
    tx = tx_a_to_b(alice, bob)
    assert bc.add_transaction(tx) == tx.tx_id
    assert bc.mempool == [tx] and bc.get_balance(alice.address) == 100        # solde confirmé inchangé


def test_mempool_rejects_non_transaction_objects(bc):
    for bad in (None, {}, "tx", 5, object()):
        with pytest.raises(InvalidTransactionError):
            bc.add_transaction(bad)


def test_mempool_rejects_duplicate(bc, alice, bob):
    tx = tx_a_to_b(alice, bob)
    bc.add_transaction(tx)
    with pytest.raises(InvalidTransactionError):
        bc.add_transaction(tx)
    assert len(bc.mempool) == 1


def test_mempool_rejects_bad_signature(bc, alice, bob):
    tx = tx_a_to_b(alice, bob)
    tx.amount = 99
    before = snapshot(bc)
    with pytest.raises(InvalidTransactionError, match="signature"):
        bc.add_transaction(tx)
    assert snapshot(bc) == before


# --- Nonces ------------------------------------------------------------------------------------------------------------------

def test_transaction_with_invalid_nonce_rejected(bc, alice, bob):
    with pytest.raises(InvalidTransactionError, match="trop grand"):
        bc.add_transaction(tx_a_to_b(alice, bob, nonce=1))            # trou : le premier nonce est 0
    with pytest.raises(InvalidTransactionError, match="trop grand"):
        bc.add_transaction(tx_a_to_b(alice, bob, nonce=5))


def test_mempool_accepts_consecutive_nonces_in_order(bc, alice, bob):
    bc.add_transaction(tx_a_to_b(alice, bob, 10, 0))
    bc.add_transaction(tx_a_to_b(alice, bob, 20, 1, ts=TS0 + 2))
    with pytest.raises(InvalidTransactionError):
        bc.add_transaction(tx_a_to_b(alice, bob, 5, 3, ts=TS0 + 3))   # saute le nonce 2


def test_nonce_cannot_be_reused_after_confirmation(bc, alice, bob):
    bc.add_transaction(tx_a_to_b(alice, bob, 10, 0))
    bc.mine_pending_transactions(timestamp=TS0 + 5)
    assert bc.get_nonce(alice.address) == 1
    with pytest.raises(InvalidTransactionError, match="déjà consommé"):
        bc.add_transaction(tx_a_to_b(alice, bob, 10, 0, ts=TS0 + 9))   # même nonce, autre transaction


def test_replay_of_confirmed_transaction_rejected(bc, alice, bob):
    tx = tx_a_to_b(alice, bob)
    bc.add_transaction(tx)
    bc.mine_pending_transactions(timestamp=TS0 + 5)
    before = snapshot(bc)
    with pytest.raises(InvalidTransactionError):
        bc.add_transaction(tx)
    assert snapshot(bc) == before


# --- Solde et double dépense -----------------------------------------------------------------------------------------------------

def test_insufficient_balance_rejected(bc, alice, bob, dave):
    with pytest.raises(InvalidTransactionError, match="solde insuffisant"):
        bc.add_transaction(tx_a_to_b(alice, bob, 101))
    with pytest.raises(InvalidTransactionError, match="solde insuffisant"):
        bc.add_transaction(dave.create_transaction(alice.address, 1, 0, timestamp=TS0))   # compte à 0
    bc.add_transaction(tx_a_to_b(alice, bob, 100))                                        # exactement le solde : accepté


def test_double_spend_in_mempool_rejected(bc, alice, bob, carol):
    """Alice a 100 : deux paiements de 60 ne peuvent pas coexister (les deux sont individuellement abordables)."""
    bc.add_transaction(alice.create_transaction(bob.address, 60, 0, timestamp=TS0))
    with pytest.raises(InvalidTransactionError, match="solde insuffisant"):
        bc.add_transaction(alice.create_transaction(carol.address, 60, 1, timestamp=TS0 + 1))
    with pytest.raises(InvalidTransactionError):                                           # même nonce, autre bénéficiaire
        bc.add_transaction(alice.create_transaction(carol.address, 10, 0, timestamp=TS0 + 2))
    assert len(bc.mempool) == 1


def test_double_spend_in_block_rejected_and_state_untouched(bc, alice, bob, carol):
    t1 = alice.create_transaction(bob.address, 60, 0, timestamp=TS0)
    t2 = alice.create_transaction(carol.address, 60, 1, timestamp=TS0)          # dépasserait le solde
    block = forge_block(bc, [t1, t2])
    before = snapshot(bc)
    with pytest.raises(InvalidBlockError, match="solde insuffisant"):
        bc.add_block(block)
    assert snapshot(bc) == before and bc.get_balance(alice.address) == 100


def test_double_spend_same_nonce_in_block_rejected(bc, alice, bob, carol):
    t1 = alice.create_transaction(bob.address, 10, 0, timestamp=TS0)
    t2 = alice.create_transaction(carol.address, 10, 0, timestamp=TS0)          # même nonce : double dépense
    with pytest.raises(InvalidBlockError, match="déjà consommé"):
        bc.add_block(forge_block(bc, [t1, t2]))


# --- Minage et ajout de blocs ---------------------------------------------------------------------------------------------------------

def test_mining_updates_chain_and_balances(bc, alice, bob):
    tx = tx_a_to_b(alice, bob, 30)
    bc.add_transaction(tx)
    block, result = bc.mine_pending_transactions(timestamp=TS0 + 50)
    assert bc.chain[-1] is block and block.index == 1 and block.previous_hash == bc.chain[0].hash
    assert block.hash.startswith("00") and result.attempts >= 1 and result.hash == block.hash
    assert (bc.get_balance(alice.address), bc.get_balance(bob.address)) == (70, 110)
    assert bc.get_nonce(alice.address) == 1 and bc.mempool == []
    assert bc.total_supply() == 230 and bc.is_valid()


def test_mining_empty_mempool_is_refused(bc):
    with pytest.raises(BlockchainError, match="mempool"):
        bc.mine_pending_transactions()
    assert len(bc.chain) == 1


def test_block_timestamp_never_goes_backwards(bc, alice, bob):
    bc.add_transaction(tx_a_to_b(alice, bob))
    block, _ = bc.mine_pending_transactions(timestamp=1)            # demande une date antérieure au Genesis
    assert block.timestamp == TS0 and bc.is_valid()


def test_max_transactions_per_block(alice, bob, carol):
    chain = Blockchain({alice.address: 100}, difficulty=1, genesis_timestamp=TS0, max_transactions_per_block=2)
    for n in range(3):
        chain.add_transaction(alice.create_transaction(bob.address, 1, n, timestamp=TS0 + n))
    block, _ = chain.mine_pending_transactions(timestamp=TS0 + 10)
    assert len(block.transactions) == 2 and len(chain.mempool) == 1
    chain.mine_pending_transactions(timestamp=TS0 + 20)
    assert chain.mempool == [] and chain.is_valid() and chain.get_balance(bob.address) == 3


def test_multiple_blocks_chain_is_valid(bc, alice, bob, carol):
    bc.add_transaction(alice.create_transaction(bob.address, 10, 0, timestamp=TS0 + 1))
    bc.mine_pending_transactions(timestamp=TS0 + 10)
    bc.add_transaction(bob.create_transaction(carol.address, 25, 0, timestamp=TS0 + 11))
    bc.add_transaction(alice.create_transaction(carol.address, 5, 1, timestamp=TS0 + 12))
    bc.mine_pending_transactions(timestamp=TS0 + 20)
    bc.add_transaction(carol.create_transaction(alice.address, 40, 0, timestamp=TS0 + 21))
    bc.mine_pending_transactions(timestamp=TS0 + 30)
    assert [b.index for b in bc.chain] == [0, 1, 2, 3]
    assert all(bc.chain[i].previous_hash == bc.chain[i - 1].hash for i in range(1, 4))
    assert (bc.get_balance(alice.address), bc.get_balance(bob.address), bc.get_balance(carol.address)) == (125, 65, 40)
    assert bc.total_supply() == 230 and bc.is_valid() and bc.validation_error() is None


def test_stale_mempool_transaction_is_dropped_when_building(bc, alice, bob):
    """Une transaction devenue invalide (ici : modifiée après son entrée dans la mempool) n'est pas minée."""
    good, bad = tx_a_to_b(alice, bob, 10, 0), tx_a_to_b(alice, bob, 5, 1, ts=TS0 + 2)
    bc.add_transaction(good)
    bc.add_transaction(bad)
    bad.amount = 9999
    block, _ = bc.mine_pending_transactions(timestamp=TS0 + 9)
    assert block.transactions == [good] and bc.mempool == [] and bc.is_valid()


# --- Les 11 contrôles de validation d'un bloc, un par un ---------------------------------------------------------------------

@pytest.fixture
def one_tx(alice, bob):
    return [tx_a_to_b(alice, bob, 10, 0)]


def rejected(bc, block, match):
    before = snapshot(bc)
    with pytest.raises(InvalidBlockError, match=match):
        bc.add_block(block)
    assert snapshot(bc) == before                    # atomicité : rien n'a changé
    return block


def test_check1_index_consistency(bc, one_tx):
    for wrong in (0, 2, 5):
        rejected(bc, forge_block(bc, one_tx, index=wrong), "Index")


def test_check2_previous_hash_mismatch(bc, one_tx):
    block = forge_block(bc, one_tx, previous_hash="ab" * 32)         # re-miné : hash et PoW cohérents
    block.check_hash(), block.check_proof_of_work()
    rejected(bc, block, "previous_hash")


def test_check3_incorrect_hash(bc, one_tx):
    block = forge_block(bc, one_tx)
    block.hash = "00" + "ab" * 31
    rejected(bc, block, "hash")


def test_check4_invalid_proof_of_work(bc, one_tx):
    block = forge_block(bc, one_tx, mine_it=False)
    block.nonce = 0
    while block.compute_hash().startswith("0" * bc.difficulty):
        block.nonce += 1
    block.hash = block.compute_hash()                                # cohérent mais SANS preuve de travail
    rejected(bc, block, "preuve de travail")


def test_check4_difficulty_lower_than_chain_difficulty(bc, one_tx):
    block = forge_block(bc, one_tx, difficulty=0)                    # mineur paresseux : difficulté abaissée
    block.check_proof_of_work()                                      # la PoW est valide pour SA difficulté...
    rejected(bc, block, "difficulté")                                # ...mais pas pour celle de la chaîne


def test_check5_merkle_root_mismatch(bc, one_tx):
    block = forge_block(bc, one_tx, merkle_root="12" * 32)
    rejected(bc, block, "Merkle")


def test_check5_transaction_swapped_without_updating_root(bc, alice, bob, one_tx):
    block = forge_block(bc, one_tx)
    block.transactions = [tx_a_to_b(alice, bob, 11, 0)]
    mine(block)                                                      # hash recalculé, racine laissée telle quelle
    rejected(bc, block, "Merkle")


def test_check6_malformed_transaction(bc, alice, bob):
    bad = tx_a_to_b(alice, bob)
    bad.amount = -5
    block = forge_block(bc, [], mine_it=False)
    block.transactions = [bad]
    block.merkle_root = "12" * 32
    mine(block)
    with pytest.raises(InvalidBlockError):
        bc.add_block(block)


def test_check7_invalid_signature_even_with_consistent_hash_and_merkle(bc, alice, bob):
    tx = tx_a_to_b(alice, bob, 10, 0)
    tx.amount = 11                                                   # modifiée après signature
    block = forge_block(bc, [tx])                                    # racine, hash et PoW recalculés sur la version falsifiée
    block.check_hash(), block.check_proof_of_work(), block.check_merkle_root()
    rejected(bc, block, "signature invalide")


def test_check7_signature_of_another_account(bc, alice, bob, carol):
    tx = Transaction(alice.public_key_hex, bob.address, 10, 0, TS0, "ECDSA")
    tx.signature = carol.create_transaction(bob.address, 10, 0, timestamp=TS0).signature
    rejected(bc, forge_block(bc, [tx]), "signature invalide")


def test_check8_wrong_nonce_in_block(bc, alice, bob):
    rejected(bc, forge_block(bc, [tx_a_to_b(alice, bob, 10, nonce=1)]), "trop grand")


def test_check8_nonces_must_be_ordered_inside_block(bc, alice, bob):
    t0, t1 = tx_a_to_b(alice, bob, 5, 0), tx_a_to_b(alice, bob, 5, 1, ts=TS0 + 2)
    rejected(bc, forge_block(bc, [t1, t0]), "trop grand")
    bc.add_block(forge_block(bc, [t0, t1]))                          # le bon ordre est accepté
    assert bc.get_nonce(alice.address) == 2


def test_check9_insufficient_balance(bc, alice, bob):
    rejected(bc, forge_block(bc, [tx_a_to_b(alice, bob, 101)]), "solde insuffisant")


def test_check10_replayed_transaction_in_later_block(bc, alice, bob):
    tx = tx_a_to_b(alice, bob)
    bc.add_block(forge_block(bc, [tx]))
    replay = forge_block(bc, [tx])
    rejected(bc, replay, "dupliquée")


def test_check11_duplicate_transaction_inside_one_block(bc, one_tx):
    block = forge_block(bc, [one_tx[0], one_tx[0]])
    rejected(bc, block, "dupliquée|déjà consommé")


def test_merkle_duplication_ambiguity_is_blocked_at_chain_level(bc, alice, bob):
    """[a,b,c] et [a,b,c,c] ont la même racine ; seul le rejet des doublons empêche d'en profiter."""
    txs = [tx_a_to_b(alice, bob, 1, n, ts=TS0 + n) for n in range(3)]
    legit = forge_block(bc, txs)
    cheat = forge_block(bc, txs + [txs[-1]])
    assert legit.merkle_root == cheat.merkle_root
    rejected(bc, cheat, "dupliquée|déjà consommé")
    bc.add_block(legit)
    assert bc.is_valid()


def test_allocations_only_allowed_in_genesis(bc, one_tx, carol):
    block = forge_block(bc, one_tx, allocations={carol.address: 10**6})   # tentative de création de monnaie
    rejected(bc, block, "Genesis")


def test_timestamp_must_not_precede_previous_block(bc, one_tx):
    rejected(bc, forge_block(bc, one_tx, timestamp=TS0 - 1), "horodatage")


def test_too_many_transactions_rejected(alice, bob):
    chain = Blockchain({alice.address: 100}, difficulty=1, genesis_timestamp=TS0, max_transactions_per_block=1)
    txs = [alice.create_transaction(bob.address, 1, n, timestamp=TS0) for n in range(2)]
    rejected(chain, forge_block(chain, txs), "trop de transactions")


def test_non_block_objects_rejected(bc):
    for bad in (None, {}, "block", 5):
        with pytest.raises(InvalidBlockError):
            bc.add_block(bad)


# --- Atomicité ------------------------------------------------------------------------------------------------------------------------

def test_block_validation_is_atomic_when_last_transaction_is_invalid(bc, alice, bob, carol):
    ok1 = alice.create_transaction(bob.address, 10, 0, timestamp=TS0)
    ok2 = bob.create_transaction(carol.address, 5, 0, timestamp=TS0)
    bad = carol.create_transaction(alice.address, 10**6, 0, timestamp=TS0)       # solde insuffisant
    before = snapshot(bc)
    with pytest.raises(InvalidBlockError, match="transaction 2"):
        bc.add_block(forge_block(bc, [ok1, ok2, bad]))
    assert snapshot(bc) == before                       # soldes, nonces, TX_ID : aucun changement partiel
    assert bc.get_balance(alice.address) == 100 and bc.get_nonce(alice.address) == 0
    # et la chaîne reste utilisable : un bloc valide est ensuite accepté
    bc.add_block(forge_block(bc, [ok1, ok2]))
    assert bc.get_balance(alice.address) == 90 and bc.is_valid()


def test_mempool_unchanged_when_block_rejected(bc, alice, bob):
    pending = tx_a_to_b(alice, bob)
    bc.add_transaction(pending)
    with pytest.raises(InvalidBlockError):
        bc.add_block(forge_block(bc, [pending], previous_hash="cd" * 32))
    assert bc.mempool == [pending]


# --- Modification d'anciens blocs ------------------------------------------------------------------------------------------------------------

@pytest.fixture
def three_blocks(bc, alice, bob, carol):
    bc.add_transaction(alice.create_transaction(bob.address, 10, 0, timestamp=TS0 + 1))
    bc.mine_pending_transactions(timestamp=TS0 + 10)
    bc.add_transaction(bob.create_transaction(carol.address, 20, 0, timestamp=TS0 + 11))
    bc.mine_pending_transactions(timestamp=TS0 + 20)
    bc.add_transaction(carol.create_transaction(alice.address, 5, 0, timestamp=TS0 + 21))
    bc.mine_pending_transactions(timestamp=TS0 + 30)
    assert bc.is_valid()
    return bc


def test_fully_valid_blockchain(three_blocks):
    assert three_blocks.is_valid() and three_blocks.validation_error() is None
    state = three_blocks.validate_chain()
    assert state.balances == three_blocks.get_balances()


def test_modifying_an_old_transaction_invalidates_the_chain(three_blocks):
    three_blocks.chain[1].transactions[0].amount = 1
    assert not three_blocks.is_valid()
    assert "Bloc 1" in three_blocks.validation_error()


def test_modifying_old_block_fields_invalidates_the_chain(three_blocks):
    for field, value in [("timestamp", TS0 + 11), ("nonce", 12345), ("index", 9), ("difficulty", 1)]:
        chain = Blockchain.from_dict(three_blocks.to_dict())
        setattr(chain.chain[1], field, value)
        assert not chain.is_valid(), field


def test_rehashing_a_modified_block_breaks_the_next_link(three_blocks):
    """L'attaquant refait le hash du bloc modifié : le previous_hash du bloc suivant ne correspond plus."""
    chain = Blockchain.from_dict(three_blocks.to_dict())
    block = chain.chain[1]
    block.timestamp += 1
    mine(block)                                                    # hash + PoW valides pour le bloc modifié
    block.check_integrity()
    assert not chain.is_valid()
    assert "previous_hash" in chain.validation_error() and "Bloc 2" in chain.validation_error()


def test_attacker_who_re_mines_the_whole_chain_is_still_caught_by_signatures(three_blocks):
    chain = Blockchain.from_dict(three_blocks.to_dict())
    chain.chain[1].transactions[0].amount = 1                      # montant falsifié
    for i in range(1, len(chain.chain)):                           # puis TOUT est recalculé et re-miné
        block = chain.chain[i]
        block.previous_hash = chain.chain[i - 1].hash
        block.merkle_root = block.compute_merkle_root()
        mine(block)
    assert not chain.is_valid()
    assert "signature invalide" in chain.validation_error()


def test_replacing_genesis_is_detected_by_trusted_genesis_hash(three_blocks, carol):
    chain = Blockchain.from_dict(three_blocks.to_dict())
    chain.chain[0] = Block.genesis({carol.address: 10**9}, TS0)    # autre Genesis, avec plus de fonds
    assert not chain.is_valid()
    assert "Genesis" in chain.validation_error()


def test_genesis_allocation_tampering_detected(three_blocks, alice):
    chain = Blockchain.from_dict(three_blocks.to_dict())
    chain.chain[0].allocations[alice.address] = 10**9
    assert not chain.is_valid()


def test_cached_state_tampering_is_detected_by_recomputation(three_blocks, alice):
    three_blocks._state.balances[alice.address] = 10**9            # tentative de « fabriquer » un solde
    assert three_blocks.validate_chain().balances[alice.address] != 10**9   # le vrai solde est recalculé
    assert not three_blocks.is_valid()


def test_cached_tx_ids_and_nonces_tampering_is_detected(three_blocks, alice):
    """Effacer un TX_ID du cache (pour permettre un rejeu) ou changer un nonce en cache est détecté."""
    cache = three_blocks._state
    removed = next(iter(cache.tx_ids))
    cache.tx_ids.discard(removed)
    assert not three_blocks.is_valid()
    cache.tx_ids.add(removed)
    assert three_blocks.is_valid()
    cache.nonces[alice.address] = 0
    assert not three_blocks.is_valid()


def test_removed_or_reordered_blocks_detected(three_blocks):
    removed = Blockchain.from_dict(three_blocks.to_dict())
    del removed.chain[2]
    assert not removed.is_valid()
    swapped = Blockchain.from_dict(three_blocks.to_dict())
    swapped.chain[1], swapped.chain[2] = swapped.chain[2], swapped.chain[1]
    assert not swapped.is_valid()


def test_validate_chain_argument_errors(three_blocks):
    for bad in ([], "chain", 5):
        with pytest.raises(InvalidChainError):
            three_blocks.validate_chain(bad)
    with pytest.raises(InvalidChainError):
        three_blocks.validate_chain([object()])


# --- Sauvegarde et chargement ---------------------------------------------------------------------------------------------------------------------------

def test_dict_roundtrip_revalidates(three_blocks):
    data = json.loads(json.dumps(three_blocks.to_dict()))
    loaded = Blockchain.from_dict(data)
    assert loaded.last_block.hash == three_blocks.last_block.hash
    assert loaded.get_balances() == three_blocks.get_balances() and loaded.is_valid()


def test_save_and_load_file(three_blocks, tmp_path):
    path = tmp_path / "chain.json"
    three_blocks.save(path)
    loaded = Blockchain.load(path, expected_genesis_hash=three_blocks.genesis_hash)
    assert loaded.is_valid() and loaded.chain[-1].hash == three_blocks.chain[-1].hash
    with pytest.raises(InvalidChainError, match="Genesis"):
        Blockchain.load(path, expected_genesis_hash="cd" * 32)


def test_tampered_file_is_rejected_on_load(three_blocks, tmp_path):
    data = three_blocks.to_dict()
    data["blocks"][1]["transactions"][0]["amount"] = 1
    with pytest.raises(InvalidChainError):
        Blockchain.from_dict(data)
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(InvalidChainError):
        Blockchain.load(path)
    with pytest.raises(InvalidChainError):
        Blockchain.load(tmp_path / "absent.json")


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(format="other/v9"), lambda d: d.update(extra=1), lambda d: d.update(blocks=[]),
    lambda d: d.update(blocks="x"), lambda d: d.update(difficulty=-3), lambda d: d.update(difficulty=1),
    lambda d: d.update(max_transactions_per_block=0), lambda d: d["blocks"].append({"bad": 1}),
])
def test_malformed_chain_files_rejected(three_blocks, mutate):
    data = json.loads(json.dumps(three_blocks.to_dict()))
    mutate(data)
    with pytest.raises(InvalidChainError):
        Blockchain.from_dict(data)
    with pytest.raises(InvalidChainError):
        Blockchain.from_dict("nonsense")


def test_saved_chain_contains_no_private_key(three_blocks, alice, bob, carol, tmp_path):
    path = tmp_path / "chain.json"
    three_blocks.save(path)
    text = path.read_text(encoding="utf-8")
    for wallet in (alice, bob, carol):
        secret = wallet._private_key
        assert (format(secret, "064x") if isinstance(secret, int) else secret.hex()) not in text
