"""Tests du mélange ECDSA + EdDSA dans une même chaîne / un même bloc."""

import pytest

from blockchain import InvalidBlockError, Transaction, merkle_proof, verify_merkle_proof

from conftest import TS0, forge_block, snapshot


def mixed_block(bc, alice, bob, carol, dave):
    """Bloc contenant 2 transactions ECDSA (alice, carol) et 2 EdDSA (bob, dave après réception)."""
    txs = [
        alice.create_transaction(bob.address, 20, 0, timestamp=TS0 + 1),     # ECDSA -> compte EdDSA
        bob.create_transaction(alice.address, 15, 0, timestamp=TS0 + 2),     # EdDSA -> compte ECDSA
        carol.create_transaction(dave.address, 10, 0, timestamp=TS0 + 3),    # ECDSA -> compte EdDSA
    ]
    for tx in txs:
        bc.add_transaction(tx)
    return txs


def test_mixed_block_is_mined_and_valid(bc, alice, bob, carol, dave):
    txs = mixed_block(bc, alice, bob, carol, dave)
    block, _ = bc.mine_pending_transactions(timestamp=TS0 + 10)
    assert {t.signature_type for t in block.transactions} == {"ECDSA", "EdDSA"}
    assert block.transactions == txs and bc.is_valid()
    assert (bc.get_balance(alice.address), bc.get_balance(bob.address),
            bc.get_balance(carol.address), bc.get_balance(dave.address)) == (95, 85, 40, 10)
    assert bc.total_supply() == 230


def test_public_key_serialization_differs_per_algorithm(alice, bob):
    assert len(alice.public_key_hex) == 66 and alice.public_key_hex[:2] in ("02", "03")   # SEC1 compressé
    assert len(bob.public_key_hex) == 64                                                    # 32 octets RFC 8032
    assert alice.address != bob.address and len(alice.address) == len(bob.address) == 64


def test_merkle_proofs_for_every_transaction_of_a_mixed_block(bc, alice, bob, carol, dave):
    mixed_block(bc, alice, bob, carol, dave)
    block, _ = bc.mine_pending_transactions(timestamp=TS0 + 10)
    ids = [t.tx_id for t in block.transactions]
    for i, tx_id in enumerate(ids):
        proof = merkle_proof(ids, i)
        assert verify_merkle_proof(tx_id, proof, block.merkle_root)
        assert not verify_merkle_proof(ids[(i + 1) % len(ids)], proof, block.merkle_root)


def test_signature_type_swap_is_rejected_at_chain_level(bc, alice, bob):
    """Changer signature_type (même signature) est refusé : mempool, et bloc posé à la main."""
    from blockchain import InvalidTransactionError
    from blockchain.utils import ZERO_HASH
    tx = alice.create_transaction(bob.address, 10, 0, timestamp=TS0 + 1)       # ECDSA
    tx2 = bob.create_transaction(alice.address, 10, 0, timestamp=TS0 + 1)      # EdDSA
    forged = [Transaction(tx.sender, tx.recipient, tx.amount, tx.nonce, tx.timestamp, "EdDSA", tx.signature),
              Transaction(tx2.sender, tx2.recipient, tx2.amount, tx2.nonce, tx2.timestamp, "ECDSA", tx2.signature)]
    before = snapshot(bc)
    for f in forged:
        with pytest.raises(InvalidTransactionError):
            bc.add_transaction(f)                                              # refus par le mempool
        block = forge_block(bc, [], mine_it=False)                             # bloc posé à la main, racine arbitraire
        block.transactions = [f]
        block.merkle_root = "12" * 32
        from blockchain import mine
        mine(block)
        with pytest.raises(InvalidBlockError):
            bc.add_block(block)
    assert snapshot(bc) == before


def test_signature_type_cannot_be_changed_after_signing_even_with_same_key_format(bc, alice, bob):
    tx = alice.create_transaction(bob.address, 10, 0, timestamp=TS0 + 1)
    tx.signature_type = "EdDSA"
    assert not tx.verify_signature()


def test_multi_block_nonce_sequences_across_algorithms(bc, alice, bob, carol, dave):
    mixed_block(bc, alice, bob, carol, dave)
    bc.mine_pending_transactions(timestamp=TS0 + 10)
    bc.add_transaction(dave.create_transaction(alice.address, 4, 0, timestamp=TS0 + 11))
    bc.add_transaction(alice.create_transaction(dave.address, 7, 1, timestamp=TS0 + 12))
    bc.add_transaction(bob.create_transaction(carol.address, 9, 1, timestamp=TS0 + 13))
    bc.mine_pending_transactions(timestamp=TS0 + 20)
    assert [bc.get_nonce(w.address) for w in (alice, bob, carol, dave)] == [2, 2, 1, 1]
    assert bc.total_supply() == 230 and bc.is_valid()


def test_transaction_signed_by_wrong_algorithm_key_is_refused(alice, bob):
    with pytest.raises(Exception):
        tx = Transaction(alice.public_key_hex, bob.address, 1, 0, TS0, "ECDSA")
        tx.sign(bob._private_key)            # clé EdDSA pour un expéditeur ECDSA
