"""Tests de la console (saisies validées, menus) et de la session (noms, import de clés)."""

import pytest

from blockchain import Wallet
from cli.console import Console, QuitRequested
from cli.session import (KeyImportError, MAX_NAME_LENGTH, Session, create_auto_session, make_wallet,
                         parse_private_key, validate_name)
from crypto_layer import ecdsa
from crypto_layer import elliptic_curve as ec


def make_console(inputs):
    queue, lines = list(inputs), []

    def read(prompt=""):
        if not queue:
            raise EOFError
        return queue.pop(0)
    return Console(read, lines.append, read), lines


# --- Console -------------------------------------------------------------------------------------------------------------

def test_ask_int_retries_until_valid_and_reports_errors():
    c, lines = make_console(["abc", "-1", "1.5", "99", " 7 "])
    assert c.ask_int("Nombre", 1, 10) == 7
    assert sum("Entrée invalide" in line for line in lines) == 4


def test_ask_int_default_and_bounds():
    c, _ = make_console([""])
    assert c.ask_int("x", 1, 5, default=3) == 3
    c, _ = make_console(["1", "5"])
    assert (c.ask_int("x", 1, 5), c.ask_int("x", 1, 5)) == (1, 5)
    c, _ = make_console(["", "²"])                   # sans défaut : vide refusé ; chiffre non ASCII refusé
    with pytest.raises(QuitRequested):
        c.ask_int("x", 1, 5)


def test_eof_and_ctrl_c_become_quit_requested():
    c, _ = make_console([])
    for call in (lambda: c.ask("?"), lambda: c.ask_secret("?"), lambda: c.ask_int("x", 0, 1), lambda: c.confirm("?")):
        with pytest.raises(QuitRequested):
            call()

    def interrupt(prompt=""):
        raise KeyboardInterrupt
    with pytest.raises(QuitRequested):
        Console(interrupt, lambda *_: None).ask("?")


def test_confirm_parsing():
    c, _ = make_console(["o", "NON", "peut-etre", "y", ""])
    assert c.confirm("q") is True and c.confirm("q") is False
    assert c.confirm("q", default=True) is True      # « peut-etre » refusé, puis « y »
    assert c.confirm("q", default=False) is False    # Entrée = défaut


def test_ask_text_uses_validator_and_default():
    def positive(raw):
        if not raw.isdigit():
            raise ValueError("pas un nombre")
        return int(raw)
    c, lines = make_console(["x", "12"])
    assert c.ask_text("n", positive) == 12 and any("pas un nombre" in line for line in lines)
    c, _ = make_console([""])
    assert c.ask_text("n", positive, default=5) == 5


def test_menu_returns_choice_and_numbered_back():
    c, lines = make_console(["9", "2"])
    assert c.menu("T", ["a", "b"]) == 2 and any("0. Retour" in line for line in "\n".join(lines).split("\n"))
    c, lines = make_console(["3", "0", "1"])
    assert c.menu("T", ["a", "b"], numbered_back="Retour au menu principal") == 0
    assert "3. Retour au menu principal" in "\n".join(lines)
    assert c.menu("T", ["a", "b"], numbered_back="Retour") == 1           # « 0 » refusé (hors 1-3), puis « 1 »


def test_table_alignment():
    c, lines = make_console([])
    c.table(["Nom", "Solde"], [["Alice", 5], ["Bob", 120]])
    text = "\n".join(lines)
    assert "| Alice |     5 |" in text and "| Bob   |   120 |" in text


# --- Session : noms, clés importées ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw", ["", "   ", "a" * (MAX_NAME_LENGTH + 1), "Al<ice>", "é", "alice", "ALICE"])
def test_invalid_names(raw):
    with pytest.raises(ValueError):
        validate_name(raw, ["Alice"])


def test_valid_name_is_normalized():
    assert validate_name("  Mon   compte-1 ") == "Mon compte-1"


def test_import_valid_ecdsa_key_derives_public_key_and_address():
    d = 0x1234567890ABCDEF
    wallet = make_wallet("ECDSA", format(d, "064x"))
    assert wallet.public_key_hex == ecdsa.public_key_to_bytes(ecdsa.public_key_from_private(d)).hex()
    assert wallet.address == Wallet("ECDSA", d).address
    assert make_wallet("ECDSA", "0X" + format(d, "064X")).address == wallet.address        # 0x et majuscules tolérés


def test_import_valid_eddsa_key():
    seed = bytes(range(32))
    assert make_wallet("EdDSA", seed.hex()).address == Wallet("EdDSA", seed).address


@pytest.mark.parametrize("bad", ["", "12", "zz" * 32, "00" * 31, "00" * 33, "ab cd", "0" * 63 + "g"])
@pytest.mark.parametrize("algo", ["ECDSA", "EdDSA"])
def test_import_malformed_key_rejected(algo, bad):
    with pytest.raises(KeyImportError):
        make_wallet(algo, bad)


@pytest.mark.parametrize("bad", ["00" * 32, format(ec.N, "064x"), "ff" * 32])
def test_import_ecdsa_key_out_of_range_rejected(bad):
    with pytest.raises(KeyImportError, match="entre 1 et n-1"):
        parse_private_key("ECDSA", bad)


def test_import_error_never_echoes_the_secret():
    secret = "zz" + "ab" * 31
    with pytest.raises(KeyImportError) as info:
        make_wallet("EdDSA", secret)
    assert secret not in str(info.value)


def test_unknown_algorithm_rejected():
    with pytest.raises(KeyImportError):
        parse_private_key("RSA", "ab" * 32)


def test_auto_session_is_valid_and_alternates_algorithms():
    s = create_auto_session(5, difficulty=1)
    assert [a.signature_type for a in s.accounts] == ["ECDSA", "EdDSA", "ECDSA", "EdDSA", "ECDSA"]
    assert all(50 <= s.chain.get_balance(a.address) <= 200 for a in s.accounts)
    assert s.chain.is_valid() and s.chain.total_supply() == sum(s.chain.get_balance(a.address) for a in s.accounts)
    for bad in (1, 11, 0, -3):
        with pytest.raises(ValueError):
            create_auto_session(bad)


def test_session_reset_requires_positive_supply():
    from blockchain import BlockchainError
    from cli.session import Account
    accounts = [Account("A", Wallet("ECDSA")), Account("B", Wallet("EdDSA"))]
    with pytest.raises(BlockchainError):
        Session().reset(accounts, [0, 0], 1)
    s = Session()
    s.reset(accounts, [0, 7], 1)
    assert s.chain.get_balance(accounts[0].address) == 0 and s.chain.total_supply() == 7
