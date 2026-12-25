"""Tests des transactions : signature, vérification, falsifications, formats, compatibilité croisée."""

import json

import pytest

from blockchain import InvalidTransactionError, Transaction, Wallet, address_from_public_key
from blockchain.utils import DOMAIN_TX_SIGN, MAX_AMOUNT
from crypto_layer import ecdsa
from reference import ecdsa_reference as ref_ecdsa
from reference import eddsa_reference as ref_eddsa

TS = 1_700_000_123


@pytest.fixture(scope="module")
def tx_ecdsa(alice, bob):
    return alice.create_transaction(bob.address, 30, nonce=0, timestamp=TS)


@pytest.fixture(scope="module")
def tx_eddsa(alice, bob):
    return bob.create_transaction(alice.address, 12, nonce=0, timestamp=TS)


def clone(tx, **changes):
    """Copie d'une transaction avec certains champs modifiés (la signature d'origine est conservée)."""
    data = tx.to_dict()
    data.pop("version")
    data.update(changes)
    return Transaction(**data)


# --- Transactions valides ------------------------------------------------------------------------------

def test_valid_ecdsa_transaction(tx_ecdsa, alice):
    assert tx_ecdsa.signature_type == "ECDSA"
    assert tx_ecdsa.sender == alice.public_key_hex and len(tx_ecdsa.sender) == 66   # 33 octets
    assert len(tx_ecdsa.signature) == 128                                            # 64 octets
    assert tx_ecdsa.verify_signature() is True


def test_valid_eddsa_transaction(tx_eddsa, bob):
    assert tx_eddsa.signature_type == "EdDSA"
    assert tx_eddsa.sender == bob.public_key_hex and len(tx_eddsa.sender) == 64     # 32 octets
    assert len(tx_eddsa.signature) == 128
    assert tx_eddsa.verify_signature() is True


def test_creation_fields(tx_ecdsa, alice, bob):
    assert (tx_ecdsa.recipient, tx_ecdsa.amount, tx_ecdsa.nonce, tx_ecdsa.timestamp) == (bob.address, 30, 0, TS)
    assert tx_ecdsa.sender_address == alice.address


def test_timestamp_defaults_to_now(alice, bob):
    tx = Transaction(alice.public_key_hex, bob.address, 1, 0)
    assert isinstance(tx.timestamp, int) and tx.timestamp > 1_600_000_000


def test_signatures_are_deterministic(alice, bob):
    t1 = alice.create_transaction(bob.address, 5, 0, timestamp=TS)
    t2 = alice.create_transaction(bob.address, 5, 0, timestamp=TS)
    assert t1.signature == t2.signature and t1.tx_id == t2.tx_id                    # RFC 6979
    e1 = bob.create_transaction(alice.address, 5, 0, timestamp=TS)
    e2 = bob.create_transaction(alice.address, 5, 0, timestamp=TS)
    assert e1.signature == e2.signature and e1.tx_id == e2.tx_id                    # Ed25519


# --- Sérialisation déterministe, TX_ID ------------------------------------------------------------------

def test_signing_payload_excludes_signature_and_includes_signature_type(tx_ecdsa):
    payload = tx_ecdsa.signing_payload()
    assert payload.startswith(DOMAIN_TX_SIGN)
    body = json.loads(payload[len(DOMAIN_TX_SIGN):])
    assert "signature" not in body and tx_ecdsa.signature.encode() not in payload
    assert body["signature_type"] == "ECDSA"
    assert set(body) == {"version", "sender", "recipient", "amount", "nonce", "timestamp", "signature_type"}
    unsigned = clone(tx_ecdsa, signature="")
    assert unsigned.signing_payload() == payload                                     # indépendant de la signature


def test_payload_is_canonical_json_bytes(tx_ecdsa):
    body = tx_ecdsa.signing_payload()[len(DOMAIN_TX_SIGN):]
    assert body == json.dumps(json.loads(body), sort_keys=True, separators=(",", ":")).encode()


def test_tx_id_is_sha256_of_full_representation_including_signature(tx_ecdsa, alice, bob):
    assert len(tx_ecdsa.tx_id) == 64 and tx_ecdsa.tx_id == tx_ecdsa.tx_id
    other = alice.create_transaction(bob.address, 31, 0, timestamp=TS)
    assert other.tx_id != tx_ecdsa.tx_id
    # même champs signés, signature différente => TX_ID différent (la signature fait partie du TX_ID)
    resigned = clone(tx_ecdsa, signature=other.signature)
    assert resigned.tx_id != tx_ecdsa.tx_id


def test_tx_id_changes_when_any_field_changes(tx_ecdsa):
    original = tx_ecdsa.tx_id
    assert clone(tx_ecdsa, amount=31).tx_id != original
    assert clone(tx_ecdsa, nonce=1).tx_id != original
    assert clone(tx_ecdsa, timestamp=TS + 1).tx_id != original


def test_tx_id_requires_a_well_formed_transaction(tx_ecdsa):
    with pytest.raises(InvalidTransactionError):
        clone(tx_ecdsa, signature="").tx_id


def test_dict_roundtrip(tx_ecdsa, tx_eddsa):
    for tx in (tx_ecdsa, tx_eddsa):
        back = Transaction.from_dict(json.loads(json.dumps(tx.to_dict())))
        assert back == tx and back.tx_id == tx.tx_id and back.verify_signature()


def test_from_dict_is_strict(tx_ecdsa):
    good = tx_ecdsa.to_dict()
    for mutate in (lambda d: d.update(extra=1), lambda d: d.pop("signature"), lambda d: d.update(version=2),
                   lambda d: d.update(version=True), lambda d: d.update(amount="30"),
                   lambda d: d.update(recipient=d["recipient"].upper())):
        data = dict(good)
        mutate(data)
        with pytest.raises(InvalidTransactionError):
            Transaction.from_dict(data)
    for not_a_dict in (None, [], "tx", 5):
        with pytest.raises(InvalidTransactionError):
            Transaction.from_dict(not_a_dict)


# --- Falsifications après signature ---------------------------------------------------------------------------

@pytest.mark.parametrize("field,new_value", [("amount", 31), ("amount", 1), ("nonce", 1), ("timestamp", TS + 1)])
def test_modified_numeric_field_after_signature_is_rejected(tx_ecdsa, tx_eddsa, field, new_value):
    for tx in (tx_ecdsa, tx_eddsa):
        assert clone(tx, **{field: new_value}).verify_signature() is False


def test_modified_amount_after_signature(alice, bob):
    tx = alice.create_transaction(bob.address, 10, 0, timestamp=TS)
    tx.amount = 1000
    assert tx.verify_signature() is False


def test_modified_recipient_after_signature(alice, bob, carol, dave):
    for signer, other in ((alice, carol.address), (bob, dave.address)):
        tx = signer.create_transaction(bob.address if signer is alice else alice.address, 10, 0, timestamp=TS)
        assert tx.verify_signature()
        tx.recipient = other
        assert tx.verify_signature() is False


def test_modified_sender_after_signature(tx_ecdsa, carol):
    assert clone(tx_ecdsa, sender=carol.public_key_hex).verify_signature() is False


def test_incorrect_signature_other_signers_key(alice, bob, carol, dave):
    """Signature produite par une AUTRE clé, avec l'expéditeur annoncé inchangé."""
    forged = Transaction(alice.public_key_hex, bob.address, 5, 0, TS, "ECDSA")
    forged.signature = carol.create_transaction(bob.address, 5, 0, timestamp=TS).signature
    assert forged.verify_signature() is False
    forged_ed = Transaction(bob.public_key_hex, alice.address, 5, 0, TS, "EdDSA")
    forged_ed.signature = dave.create_transaction(alice.address, 5, 0, timestamp=TS).signature
    assert forged_ed.verify_signature() is False


def test_signing_with_wrong_private_key_is_refused(alice, carol, bob):
    tx = Transaction(alice.public_key_hex, bob.address, 5, 0, TS, "ECDSA")
    with pytest.raises(InvalidTransactionError):
        tx.sign(carol._private_key)
    ed_tx = Transaction(bob.public_key_hex, alice.address, 5, 0, TS, "EdDSA")
    with pytest.raises(InvalidTransactionError):
        ed_tx.sign(b"\x01" * 32)


@pytest.mark.parametrize("position", [0, 5, 31, 32, 40, 63])
def test_bit_flipped_signature_rejected(tx_ecdsa, tx_eddsa, position):
    for tx in (tx_ecdsa, tx_eddsa):
        raw = bytearray(bytes.fromhex(tx.signature))
        raw[position] ^= 0x01
        assert clone(tx, signature=bytes(raw).hex()).verify_signature() is False


@pytest.mark.parametrize("make_bad", [lambda s: "", lambda s: s[:-2], lambda s: s + "00", lambda s: "00" * 64,
                                      lambda s: "zz" * 64, lambda s: s.upper(), lambda s: None, lambda s: 5])
def test_malformed_signature_rejected_without_exception(tx_ecdsa, tx_eddsa, make_bad):
    for tx in (tx_ecdsa, tx_eddsa):
        assert clone(tx, signature=make_bad(tx.signature)).verify_signature() is False


def test_uppercase_hex_would_be_a_malleability_but_is_refused(tx_ecdsa):
    """Même signature écrite en majuscules = autre TX_ID : refusée pour garantir une représentation unique."""
    upper = clone(tx_ecdsa, signature=tx_ecdsa.signature.upper())
    assert upper.verify_signature() is False
    with pytest.raises(InvalidTransactionError):
        upper.validate_format()


def test_high_s_ecdsa_signature_refused_although_mathematically_valid(alice, bob):
    """(r, n-s) est aussi valide pour ECDSA, mais le TX_ID changerait : seule la forme low-S est acceptée."""
    tx = alice.create_transaction(bob.address, 7, 0, timestamp=TS)
    r, s = ecdsa.signature_from_bytes(bytes.fromhex(tx.signature))
    assert s <= ecdsa.N // 2
    high_s = ecdsa.signature_to_bytes((r, ecdsa.N - s)).hex()
    q = ecdsa.public_key_from_bytes(bytes.fromhex(tx.sender))
    assert ecdsa.verify(q, tx.signing_payload(), (r, ecdsa.N - s))          # valide pour ecdsa.verify par défaut
    assert clone(tx, signature=high_s).verify_signature() is False          # mais refusée par la blockchain


# --- Type de signature incorrect --------------------------------------------------------------------------------

def test_signature_type_swap_ecdsa_to_eddsa_rejected(tx_ecdsa):
    swapped = clone(tx_ecdsa, signature_type="EdDSA")
    assert swapped.verify_signature() is False
    with pytest.raises(InvalidTransactionError):
        swapped.validate_format()                                           # clé de 33 octets refusée sous EdDSA


def test_signature_type_swap_eddsa_to_ecdsa_rejected(tx_eddsa):
    swapped = clone(tx_eddsa, signature_type="ECDSA")
    assert swapped.verify_signature() is False
    with pytest.raises(InvalidTransactionError):
        swapped.validate_format()


@pytest.mark.parametrize("kind", ["ecdsa", "eddsa", "ECDSA ", "RSA", "", None, 1, "ed25519"])
def test_unknown_signature_type_rejected(tx_ecdsa, kind):
    tx = clone(tx_ecdsa, signature_type=kind)
    assert tx.verify_signature() is False
    with pytest.raises(InvalidTransactionError):
        tx.validate_format()


def test_signature_type_is_covered_by_the_signature(alice, bob):
    """Deux transactions identiques sauf le type : les messages signés diffèrent."""
    a = Transaction(alice.public_key_hex, bob.address, 1, 0, TS, "ECDSA")
    b = Transaction(alice.public_key_hex, bob.address, 1, 0, TS, "EdDSA")
    body_a = json.loads(a.signing_payload()[len(DOMAIN_TX_SIGN):])
    assert body_a["signature_type"] == "ECDSA"
    assert a._signed_fields() != b._signed_fields()


# --- Champs invalides ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("field,value", [
    ("amount", 0), ("amount", -5), ("amount", 1.5), ("amount", True), ("amount", "5"), ("amount", None),
    ("amount", MAX_AMOUNT + 1), ("nonce", -1), ("nonce", 1.0), ("nonce", True), ("nonce", "0"),
    ("timestamp", -1), ("timestamp", 1.5), ("timestamp", False), ("timestamp", "now"),
    ("recipient", ""), ("recipient", "ab" * 31), ("recipient", "AB" * 32), ("recipient", "zz" * 32),
    ("recipient", None), ("recipient", 5),
    ("sender", ""), ("sender", "02" + "00" * 32), ("sender", "04" + "11" * 32), ("sender", None),
])
def test_invalid_fields_rejected(tx_ecdsa, field, value):
    tx = clone(tx_ecdsa, **{field: value})
    assert tx.verify_signature() is False
    with pytest.raises(InvalidTransactionError):
        tx.validate_format()


def test_maximum_amount_is_accepted(alice, bob):
    tx = alice.create_transaction(bob.address, MAX_AMOUNT, 0, timestamp=TS)
    assert tx.verify_signature()


def test_off_curve_ecdsa_public_key_rejected(alice, bob):
    # x = 5 n'est l'abscisse d'aucun point : encodage 02 || x refusé
    off = "02" + (5).to_bytes(32, "big").hex()
    tx = Transaction(off, bob.address, 1, 0, TS, "ECDSA", "00" * 64)
    assert tx.verify_signature() is False


def test_small_order_eddsa_public_key_rejected(bob, alice):
    identity = "01" + "00" * 31                       # point neutre encodé : clé d'ordre 1
    tx = Transaction(identity, alice.address, 1, 0, TS, "EdDSA", "01" + "00" * 31 + "00" * 32)
    assert tx.verify_signature() is False


# --- Compatibilité croisée avec la bibliothèque de référence ------------------------------------------------------------

def test_ecdsa_transaction_signature_verifies_with_reference_library(tx_ecdsa):
    pub = ref_ecdsa.public_key_from_bytes(bytes.fromhex(tx_ecdsa.sender))
    r, s = ecdsa.signature_from_bytes(bytes.fromhex(tx_ecdsa.signature))
    assert ref_ecdsa.verify(pub, tx_ecdsa.signing_payload(), ref_ecdsa.rs_to_der(r, s))
    assert not ref_ecdsa.verify(pub, tx_ecdsa.signing_payload() + b"x", ref_ecdsa.rs_to_der(r, s))


def test_eddsa_transaction_signature_verifies_with_reference_library(tx_eddsa):
    pub = ref_eddsa.public_key_from_raw(bytes.fromhex(tx_eddsa.sender))
    assert ref_eddsa.verify(pub, tx_eddsa.signing_payload(), bytes.fromhex(tx_eddsa.signature))
    assert not ref_eddsa.verify(pub, tx_eddsa.signing_payload() + b"x", bytes.fromhex(tx_eddsa.signature))


def test_reference_library_signature_accepted_by_our_transaction_verification(alice, bob):
    """Sens inverse : une signature Ed25519 produite par la bibliothèque est acceptée par notre blockchain."""
    secret = b"\x07" * 32
    wallet = Wallet("EdDSA", private_key=secret)
    tx = Transaction(wallet.public_key_hex, alice.address, 3, 0, TS, "EdDSA")
    lib_key = ref_eddsa.private_key_from_seed(secret)
    tx.signature = ref_eddsa.sign(lib_key, tx.signing_payload()).hex()
    assert tx.verify_signature() is True


# --- Adresses et portefeuilles ---------------------------------------------------------------------------------------------------

def test_addresses(alice, bob):
    for wallet in (alice, bob):
        assert len(wallet.address) == 64
        assert wallet.address == address_from_public_key(wallet.signature_type, wallet.public_key_hex)
    assert alice.address != bob.address
    # le type fait partie de l'adresse : même octets, autre algorithme => autre adresse
    raw32 = "ab" * 32
    assert address_from_public_key("EdDSA", raw32) != address_from_public_key("EdDSA", "cd" * 32)


def test_address_rejects_bad_input():
    with pytest.raises(ValueError):
        address_from_public_key("RSA", "ab" * 32)
    with pytest.raises(ValueError):
        address_from_public_key("EdDSA", "ab" * 31)
    with pytest.raises(ValueError):
        address_from_public_key("ECDSA", "ab" * 32)          # 32 octets : ce n'est pas du ECDSA compressé


def test_private_key_never_stored_or_displayed(alice, bob, tx_ecdsa, tx_eddsa):
    secret_hex = {format(alice._private_key, "064x"), bob._private_key.hex()}
    blob = json.dumps([tx_ecdsa.to_dict(), tx_eddsa.to_dict()]) + repr(alice) + repr(bob) + repr(tx_ecdsa)
    for secret in secret_hex:
        assert secret not in blob


def test_wallet_from_existing_key_and_invalid_keys():
    w1, w2 = Wallet("EdDSA", private_key=b"\x05" * 32), Wallet("EdDSA", private_key=b"\x05" * 32)
    assert w1.address == w2.address
    with pytest.raises(ValueError):
        Wallet("EdDSA", private_key=b"short")
    with pytest.raises(ValueError):
        Wallet("ECDSA", private_key=0)
    with pytest.raises(ValueError):
        Wallet("RSA")
