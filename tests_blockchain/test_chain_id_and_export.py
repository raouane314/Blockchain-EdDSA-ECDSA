"""Identifiant de chaîne (anti-rejeu inter-chaînes) et schéma d'export JSON explicite."""

import json

import pytest

from blockchain import (Blockchain, InvalidBlockError, InvalidChainError, InvalidTransactionError, Transaction,
                        Wallet)
from blockchain.utils import DOMAIN_TX_ID, canonical_json, sha256_hex

from conftest import TS0, forge_block, snapshot


def two_chains(enforce=False):
    a = Wallet("ECDSA")
    kwargs = dict(difficulty=1, enforce_chain_id=enforce)
    return a, Blockchain({a.address: 100}, genesis_timestamp=TS0, **kwargs), \
        Blockchain({a.address: 100}, genesis_timestamp=TS0 + 1, **kwargs)


# --- chain_id -------------------------------------------------------------------------------------------------------

def test_chain_id_is_the_genesis_hash_and_differs_between_chains():
    _, one, two = two_chains()
    assert one.chain_id == one.genesis_hash != two.chain_id


def test_chain_id_is_part_of_the_signed_message():
    a = Wallet("ECDSA")
    tx = a.create_transaction(Wallet("EdDSA").address, 5, 0, TS0, chain_id="ab" * 32)
    assert b'"chain_id":"' + b"ab" * 32 in tx.signing_payload() and tx.verify_signature()
    tx.chain_id = "cd" * 32
    assert not tx.verify_signature()                         # changer la chaîne visée casse la signature
    tx.chain_id = None
    assert not tx.verify_signature()                         # idem pour la retirer


def test_without_chain_id_the_signed_message_is_unchanged():
    a = Wallet("ECDSA")
    tx = a.create_transaction(Wallet("EdDSA").address, 5, 0, TS0)
    assert b"chain_id" not in tx.signing_payload() and "chain_id" not in tx.to_dict()
    assert tx.tx_id == sha256_hex(DOMAIN_TX_ID + canonical_json(tx.to_dict()))


@pytest.mark.parametrize("bad", ["AB" * 32, "ab" * 31, "zz" * 32, 5, "", b"ab" * 32])
def test_invalid_chain_id_rejected(bad):
    tx = Transaction(Wallet("ECDSA").public_key_hex, "ab" * 32, 1, 0, TS0, "ECDSA", "00" * 64, chain_id=bad)
    with pytest.raises(InvalidTransactionError, match="chaîne"):
        tx.validate_fields()


def test_cross_chain_replay_works_without_chain_id_and_is_blocked_with_it():
    """Même compte et mêmes fonds sur deux chaînes : sans chain_id la transaction est rejouable ailleurs."""
    a, one, two = two_chains()
    b = Wallet("EdDSA")
    legacy = a.create_transaction(b.address, 40, 0, timestamp=TS0 + 5)
    one.add_transaction(legacy)
    two.add_transaction(legacy)                              # accepté par l'AUTRE chaîne : rejeu inter-chaînes
    one.mine_pending_transactions(timestamp=TS0 + 9)
    two.mine_pending_transactions(timestamp=TS0 + 9)
    assert one.get_balance(b.address) == two.get_balance(b.address) == 40
    # avec chain_id signé :
    a2, c1, c2 = two_chains()
    bound = a2.create_transaction(b.address, 40, 0, timestamp=TS0 + 5, chain_id=c1.chain_id)
    c1.add_transaction(bound)
    with pytest.raises(InvalidTransactionError, match="autre chaîne"):
        c2.add_transaction(bound)
    assert c2.mempool == [] and c2.get_balance(b.address) == 0


def test_enforcing_chain_requires_a_chain_id():
    a, chain, _ = two_chains(enforce=True)
    b = Wallet("EdDSA")
    with pytest.raises(InvalidTransactionError, match="chain_id"):
        chain.add_transaction(a.create_transaction(b.address, 1, 0, timestamp=TS0 + 1))
    good = a.create_transaction(b.address, 1, 0, timestamp=TS0 + 1, chain_id=chain.chain_id)
    chain.add_transaction(good)
    chain.mine_pending_transactions(timestamp=TS0 + 2)
    assert chain.is_valid()


def test_enforcing_chain_rejects_blocks_with_unbound_transactions():
    a, chain, _ = two_chains(enforce=True)
    before = snapshot(chain)
    with pytest.raises(InvalidBlockError, match="chain_id"):
        chain.add_block(forge_block(chain, [a.create_transaction(Wallet("EdDSA").address, 1, 0, timestamp=TS0 + 1)]))
    assert snapshot(chain) == before


def test_tampering_with_enforcement_flag_in_file_is_detected():
    a, chain, _ = two_chains(enforce=True)
    chain.add_transaction(a.create_transaction(Wallet("EdDSA").address, 1, 0, timestamp=TS0 + 1,
                                               chain_id=chain.chain_id))
    chain.mine_pending_transactions(timestamp=TS0 + 2)
    data = json.loads(json.dumps(chain.to_dict()))
    assert Blockchain.from_dict(data).enforce_chain_id is True
    data["chain_id"] = "00" * 32
    with pytest.raises(InvalidChainError, match="chain_id"):
        Blockchain.from_dict(data)
    data["chain_id"], data["enforce_chain_id"] = chain.chain_id, "oui"
    with pytest.raises(InvalidChainError):
        Blockchain.from_dict(data)


def test_non_boolean_enforce_flag_refused():
    with pytest.raises(Exception, match="booléen"):
        Blockchain({Wallet("ECDSA").address: 5}, enforce_chain_id=1)


# --- Schéma d'export ------------------------------------------------------------------------------------------------

EXPORT_KEYS = {"version", "tx_id", "sender_address", "sender_public_key", "recipient_address", "amount", "nonce",
               "timestamp", "signature_type", "signature"}


@pytest.mark.parametrize("algo", ["ECDSA", "EdDSA"])
def test_export_dict_has_explicit_names_and_correct_values(algo):
    w, b = Wallet(algo), Wallet("EdDSA")
    tx = w.create_transaction(b.address, 7, 3, timestamp=TS0)
    d = tx.to_export_dict()
    assert set(d) == EXPORT_KEYS and d["version"] == 1
    assert (d["sender_address"], d["sender_public_key"], d["recipient_address"]) == (w.address, w.public_key_hex, b.address)
    assert (d["amount"], d["nonce"], d["timestamp"], d["signature_type"]) == (7, 3, TS0, algo)
    assert d["tx_id"] == tx.tx_id and d["signature"] == tx.signature
    assert "sender" not in d and "recipient" not in d              # anciens noms ambigus supprimés de l'export


def test_export_roundtrip_with_and_without_chain_id():
    w, b = Wallet("ECDSA"), Wallet("EdDSA")
    for chain_id in (None, "ef" * 32):
        tx = w.create_transaction(b.address, 7, 0, timestamp=TS0, chain_id=chain_id)
        again = Transaction.from_export_dict(json.loads(json.dumps(tx.to_export_dict())))
        assert again == tx and again.tx_id == tx.tx_id and again.verify_signature()
        assert ("chain_id" in tx.to_export_dict()) == (chain_id is not None)


def test_export_import_rejects_inconsistent_derived_fields_and_malformed_input():
    w, b = Wallet("ECDSA"), Wallet("EdDSA")
    d = w.create_transaction(b.address, 7, 0, timestamp=TS0).to_export_dict()
    mutations = [lambda x: x.update(tx_id="00" * 32), lambda x: x.update(sender_address=b.address),
                 lambda x: x.update(version=2), lambda x: x.update(extra=1), lambda x: x.pop("tx_id"),
                 lambda x: x.update(amount=8),                       # tx_id ne correspond plus au contenu
                 lambda x: x.update(signature=x["signature"].upper()), lambda x: x.update(sender_public_key="02")]
    for mutate in mutations:
        bad = dict(d)
        mutate(bad)
        with pytest.raises(InvalidTransactionError):
            Transaction.from_export_dict(bad)
    for junk in (None, [], "tx", 5):
        with pytest.raises(InvalidTransactionError):
            Transaction.from_export_dict(junk)


def test_export_does_not_change_signature_or_tx_id_rules():
    w, b = Wallet("EdDSA"), Wallet("ECDSA")
    tx = w.create_transaction(b.address, 7, 0, timestamp=TS0)
    again = Transaction.from_export_dict(tx.to_export_dict())
    assert again.signing_payload() == tx.signing_payload() and again.signature == tx.signature
    assert tx.tx_id == sha256_hex(DOMAIN_TX_ID + canonical_json(tx.to_dict()))


def sample_chain():
    a, b = Wallet("ECDSA"), Wallet("EdDSA")
    chain = Blockchain({a.address: 50, b.address: 10}, difficulty=1, genesis_timestamp=TS0)
    chain.add_transaction(a.create_transaction(b.address, 20, 0, timestamp=TS0 + 1))
    chain.add_transaction(b.create_transaction(a.address, 5, 0, timestamp=TS0 + 2))
    chain.mine_pending_transactions(timestamp=TS0 + 3)
    chain.add_transaction(a.create_transaction(b.address, 1, 1, timestamp=TS0 + 4))      # reste dans la mempool
    return a, b, chain


def test_chain_export_schema_contents_and_exclusions(tmp_path):
    a, b, chain = sample_chain()
    path = tmp_path / "chain.json"
    chain.save(path)
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["format"] == "armo-edu-chain/v2" and set(data) == {
        "format", "difficulty", "max_transactions_per_block", "chain_id", "enforce_chain_id", "blocks"}
    txs = data["blocks"][1]["transactions"]
    assert len(txs) == 2 and all(set(t) == EXPORT_KEYS for t in txs)
    assert "mempool" not in text and txs[0]["amount"] == 20
    assert chain.mempool and all(t.tx_id not in text for t in chain.mempool)       # la mempool n'est pas exportée
    for w in (a, b):
        key = w._private_key
        assert (format(key, "064x") if isinstance(key, int) else key.hex()) not in text
    loaded = Blockchain.load(path)
    assert loaded.is_valid() and loaded.get_balances() == chain.get_balances() and loaded.chain_id == chain.chain_id


def test_chain_import_detects_tampering_of_exported_transactions():
    _, _, chain = sample_chain()
    for field, value in (("amount", 1), ("nonce", 5), ("tx_id", "00" * 32), ("sender_address", "11" * 32)):
        data = json.loads(json.dumps(chain.to_dict()))
        data["blocks"][1]["transactions"][0][field] = value
        with pytest.raises(InvalidChainError):
            Blockchain.from_dict(data)


def test_legacy_v1_files_are_still_readable():
    _, _, chain = sample_chain()
    data = json.loads(json.dumps(chain.to_dict()))
    data["format"] = "armo-edu-chain/v1"
    del data["chain_id"], data["enforce_chain_id"]
    for block in data["blocks"]:
        block["transactions"] = [Transaction.from_export_dict(t).to_dict() for t in block["transactions"]]
    loaded = Blockchain.from_dict(data)
    assert loaded.is_valid() and loaded.get_balances() == chain.get_balances()
    data["extra"] = 1                                                   # clés supplémentaires toujours refusées
    with pytest.raises(InvalidChainError):
        Blockchain.from_dict(data)
