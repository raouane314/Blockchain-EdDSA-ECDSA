"""Réorganisation du menu : couche cryptographique autonome, gestion de la blockchain, fiches verticales, noms de la démo."""

import json

import pytest

from blockchain import Wallet
from cli.auto_demo import run_demo
from cli.console import Console
from cli.session import Account, Session, create_auto_session
from conftest import scripted_app

DEMO_NAMES = ("Yacine", "Sara", "Ahmed", "Manel")
OLD_NAMES = ("Alice", "Bob", "Carol", "Dave")


def run(inputs, session=None, legacy=True, difficulty=1):
    app, lines = scripted_app(inputs, difficulty, legacy=legacy)
    if session is not None:
        app.session = session
    assert app.run() == 0
    return app, "\n".join(lines)


def custom_session(names=("1", "2"), balances=(100, 0)):
    session = Session()
    accounts = [Account(n, Wallet("ECDSA" if i % 2 == 0 else "EdDSA")) for i, n in enumerate(names)]
    session.reset(accounts, list(balances), 1)
    return session


# --- 1. Couche cryptographique accessible SANS blockchain -------------------------------------------------------------------------

def test_crypto_layer_works_without_any_blockchain_ecdsa():
    app, text = run(["1", "3", "3", "", "", "4", "", "", "", "", "", "0", "0", "0"], legacy=False)
    assert app.session.chain is None and "Aucune blockchain" not in text
    assert "Clé publique Q" in text and "SIGNATURE VALIDE ✔" in text


def test_ecdsa_tampered_signature_is_rejected_without_blockchain():
    app, text = run(["1", "3", "3", "", "", "4", "", "", "o", "", "", "0", "0", "0"], legacy=False)
    assert "SIGNATURE INVALIDE ✘" in text and app.session.chain is None


def test_crypto_layer_works_without_any_blockchain_ed25519():
    app, text = run(["1", "3", "6", "", "", "7", "", "", "", "", "", "0", "0", "0"], legacy=False)
    assert app.session.chain is None and "SIGNATURE VALIDE ✔" in text
    app, text = run(["1", "3", "6", "", "", "7", "", "", "o", "", "", "0", "0", "0"], legacy=False)
    assert "SIGNATURE INVALIDE ✘" in text


def test_key_generation_entries_do_not_need_a_blockchain():
    app, text = run(["1", "3", "2", "", "", "0", "0", "0"], legacy=False)         # clés ECDSA : Entrée = génération aléatoire
    assert "Clé publique Q" in text and app.session.chain is None
    app, text = run(["1", "3", "5", "", "", "0", "0", "0"], legacy=False)         # clés Ed25519 : idem
    assert app.session.chain is None and "Aucune blockchain" not in text


# --- 2. Démonstration automatique : Yacine, Sara, Ahmed, Manel -----------------------------------------------------------------

def demo_text():
    lines = []
    res = run_demo(1, out=lines.append)
    return res, "\n".join(lines)


def test_demo_uses_the_new_names_everywhere_and_none_of_the_old_ones():
    res, text = demo_text()
    for name in DEMO_NAMES:
        assert text.count(name) >= 3, name
    for old in OLD_NAMES:
        assert old not in text, old
    assert "COMPTE : Yacine" in text and "COMPTE : Sara" in text and "COMPTE : Ahmed" in text and "COMPTE : Manel" in text
    assert "Yacine (ECDSA)" in text and "Sara (EdDSA)" in text and "Manel (EdDSA)" in text      # soldes
    assert "Yacine -> Sara, 30" in text and "Sara -> Ahmed, 25" in text                          # transactions
    assert res["chain_valid"] and res["ecdsa_ok"] and res["eddsa_ok"] and res["replay_rejected"]


def test_demo_account_cards_show_full_address_and_public_key():
    _, text = demo_text()
    card = text.split("COMPTE : Yacine")[1].split("=" * 40)[1]
    values = {line.split(":", 1)[0].strip(): line.split(":", 1)[1].strip() for line in card.splitlines() if ":" in line}
    assert len(values["Adresse"]) == 64 and values["Clé publique"].split()[0].__len__() == 66      # 33 octets, SEC1


def test_demo_does_not_touch_the_active_blockchain_or_its_names():
    session = custom_session()
    before = (session.chain, list(session.accounts), session.chain.get_balances())
    app, text = run(["10", ""], session)                       # démonstration automatique depuis le menu
    assert "COMPTE : Yacine" in text
    assert (app.session.chain, app.session.accounts, app.session.chain.get_balances()) == before
    assert [a.name for a in app.session.accounts] == ["1", "2"]


def test_demo_runs_without_creating_a_session_chain():
    app, _ = run(["10", ""])
    assert app.session.chain is None and app.session.accounts == []


# --- 3. Blockchain personnalisée : noms exacts, aucune donnée de démonstration ---------------------------------------------------

def create_custom(names=("1", "2")):
    """Création manuelle d'une blockchain de deux comptes nommés ``names`` (menu plat 11, configuration manuelle)."""
    return ["11", "2", "2", names[0], "1", "1", "100", names[1], "2", "1", "0", "1", "", ""]    # ... difficulté, nom, pause


def test_custom_chain_keeps_exactly_the_names_typed_in_every_display():
    inputs = create_custom() + ["12", "",                  # comptes
                                "7", "1", "2", "5", "", "",                      # transaction 1 -> 2
                                "13", "2", "", "0",                              # mempool
                                "9", "",                                         # historique
                                "31", "",                                        # rejeu (refusé)
                                "14", "", "",                                    # minage
                                "9", "",                                         # historique : transaction confirmée
                                "12", "", "0"]
    app, text = run(inputs)
    assert [a.name for a in app.session.accounts] == ["1", "2"]
    for name in DEMO_NAMES + OLD_NAMES + ("COMPTE : Compte",):
        assert name not in text, name
    assert "COMPTE : 1" in text and "COMPTE : 2" in text and "De               : 1" in text and "Vers             : 2" in text
    assert text.count("Statut           : en attente") >= 2 and "confirmée (bloc 1)" in text


def test_custom_chain_balances_and_keys_come_from_the_real_accounts():
    app, text = run(create_custom(("Zoe", "Yan")) + ["12", "", "0"])
    zoe, yan = app.session.accounts
    assert (zoe.name, yan.name) == ("Zoe", "Yan")
    assert f"Adresse          : {zoe.address}" in text and f"Clé publique     : {yan.wallet.public_key_hex}" in text
    assert "Solde            : 100" in text and "Solde            : 0" in text
    assert zoe.signature_type == "ECDSA" and yan.signature_type == "EdDSA"
    assert "Algorithme       : ECDSA" in text and "Algorithme       : EdDSA" in text


def test_demo_data_is_never_reused_after_running_the_demo_then_a_custom_chain():
    app, text = run(["10", ""] + create_custom() + ["12", "", "0"])
    after_demo = text.split("Fin de la démonstration")[1]
    for name in DEMO_NAMES + OLD_NAMES:
        assert name not in after_demo.split("COMPTE : 1")[1], name        # rien de la démo dans les affichages de la chaîne
    assert [a.name for a in app.session.accounts] == ["1", "2"]


def test_automatic_configuration_uses_neutral_names_not_demo_names():
    s = create_auto_session(4, difficulty=1)
    assert [a.name for a in s.accounts] == ["Compte 1", "Compte 2", "Compte 3", "Compte 4"]
    app, text = run(["11", "1", "3", "1", "", "12", "", "0"])
    assert "COMPTE : Compte 1" in text and not any(n in text for n in DEMO_NAMES + OLD_NAMES)


def test_creating_a_second_chain_keeps_the_first_one_and_its_names():
    session = custom_session(("Zoe", "Yan"))
    app, text = run(["7", "1", "2", "5", "", ""] + create_custom() + ["9", "", "12", "", "0"], session)
    assert len(app.workspace) == 2 and app.session is session                # la première reste active, intacte
    assert [a.name for a in session.accounts] == ["Zoe", "Yan"] and len(app.tx_history) == 1
    second = app.workspace.sessions()[1]
    assert [a.name for a in second.accounts] == ["1", "2"] and second.tx_history == []
    tail = text.split("Blockchain « Blockchain 2 » créée")[1]
    assert "Zoe" in tail and "COMPTE : 1" not in tail.split("TRANSACTION 1")[-1]          # affichages = chaîne ACTIVE


# --- 4. Fiches verticales ---------------------------------------------------------------------------------------------------------

def test_card_helper_keeps_long_values_whole_and_aligned():
    lines = []
    Console(out=lines.append).card("COMPTE : X", [("Nom", "X"), ("Clé publique", "ab" * 100), ("Nonce suivant", 0)])
    text = "\n".join(lines)
    assert "ab" * 100 in text and "…" not in text
    assert "Nom              : X" in text and "Nonce suivant    : 0" in text
    assert text.count("=" * 40) == 3


@pytest.mark.parametrize("count", [2, 3, 7, 10])
def test_account_cards_work_for_any_number_of_accounts(count):
    session = create_auto_session(count, difficulty=1)
    _, text = run(["12", "", "0"], session)
    assert text.count("COMPTE : ") == count
    for a in session.accounts:
        assert a.address in text and a.wallet.public_key_hex in text


def test_transactions_and_signatures_are_shown_in_full_cards():
    session = custom_session(("Zoe", "Yan"))
    app, text = run(["7", "1", "2", "5", "", "", "13", "2", "", "0", "9", ""], session)
    tx = session.chain.mempool[0]
    import re
    assert len(re.findall(rf"TX_ID\s+: {tx.tx_id}\n", text)) == 3            # fiche de création, mempool, historique
    assert len(re.findall(rf"Signature\s+: {tx.signature}\n", text)) == 3 and "TRANSACTION CONSTRUITE ET SIGNÉE" in text
    assert "…" not in text.split("TRANSACTION CONSTRUITE ET SIGNÉE")[1]


def test_no_private_key_in_cards_or_transaction_views():
    session = custom_session(("Zoe", "Yan"))
    app, text = run(["12", "", "7", "1", "2", "5", "", "", "13", "2", "", "0", "9", "", "14", "", ""], session)
    for a in session.accounts:
        assert a.wallet.reveal_private_key_hex() not in text


# --- 5. Gestion des transactions fusionnée --------------------------------------------------------------------------------------

def test_transaction_management_through_the_real_menu_covers_every_entry():
    session = custom_session(("Zoe", "Yan"))
    inputs = ["2", "5", "2",
              "1", "1", "2", "10", "", "",              # créer, signer, soumettre : une seule fonction de création
              "2", "1", "1", "", "n", "",               # vérifier (historique n°1, pas d'altération)
              "3", "",                                  # mempool
              "4", "",                                  # historique
              "5", "",                                  # rejeu : refusé
              "0", "0", "0", "0"]
    app, text = run(inputs, session, legacy=False)
    assert len(session.chain.mempool) == 1 and len(app.tx_history) == 1
    assert "Transaction acceptée dans la mempool" in text and "Les deux vérifications concordent" in text
    assert "MEMPOOL (TRANSACTIONS EN ATTENTE)" in text and "HISTORIQUE DES TRANSACTIONS" in text
    assert "Transaction REFUSÉE" in text and "TEST DE REJEU" in text
    assert text.count("CRÉER, SIGNER ET SOUMETTRE UNE TRANSACTION") == 1


def test_replay_after_mining_is_refused_for_both_algorithms():
    session = custom_session(("Zoe", "Yan"), (100, 100))
    for sender in ("1", "2"):
        app, text = run(["7", sender, "2" if sender == "1" else "1", "5", "", "", "14", "", "", "31", ""], session)
        assert "nonce" in text and "Transaction REFUSÉE" in text
        session = app.session


def test_replay_without_transaction_and_without_chain():
    _, text = run(["31", "n", "0"])
    assert "Aucune blockchain n'existe encore" in text
    _, text = run(["31", ""], custom_session())
    assert "Aucune transaction n'a encore été créée" in text


# --- 6. Intégrité de la blockchain ---------------------------------------------------------------------------------------------------

def test_integrity_check_lists_the_controls_and_confirms_validity():
    session = custom_session(("Zoe", "Yan"))
    _, text = run(["7", "1", "2", "5", "", "", "14", "", "", "15", "", "", "0"], session)
    for control in ("empreintes (hash) des blocs", "racines de Merkle", "preuve de travail",
                    "signatures des transactions", "nonces des comptes", "soldes", "transactions dupliquées"):
        assert f"  - " in text and control in text
    assert "CHAÎNE VALIDE (2 blocs" in text and "BLOC 1" in text and "Intégrité du bloc" in text
    assert text.count("VÉRIFIER L'INTÉGRITÉ DE LA BLOCKCHAIN") >= 1


def test_integrity_tamper_test_works_on_a_copy_only():
    session = custom_session(("Zoe", "Yan"))
    app, text = run(["7", "1", "2", "5", "", "", "14", "", "", "15", "o", "", "0"], session)
    assert "CHAÎNE INVALIDE" in text and "toujours valide" in text and app.session.chain.is_valid()


# --- 7. Export ----------------------------------------------------------------------------------------------------------------------------

def test_export_after_a_custom_session_contains_no_secret_and_no_demo_name(tmp_path):
    session = custom_session(("Zoe", "Yan"))
    path = tmp_path / "chain.json"
    run(["7", "1", "2", "5", "", "", "14", "", "", "16", str(path), ""], session)
    data = path.read_text(encoding="utf-8")
    assert json.loads(data)["blocks"] if "blocks" in json.loads(data) else json.loads(data)
    for a in session.accounts:
        assert a.wallet.reveal_private_key_hex() not in data
    assert not any(n in data for n in DEMO_NAMES + OLD_NAMES)


def test_mempool_shows_every_pending_transaction_with_its_own_card():
    session = custom_session(("Zoe", "Yan"), (100, 100))
    app, text = run(["7", "1", "2", "5", "", "", "7", "2", "1", "3", "", "", "7", "1", "2", "1", "", "", "13", "2", "", "0"],
                    session)
    view = text.split("MEMPOOL (TRANSACTIONS EN ATTENTE)")[1]
    assert len(session.chain.mempool) == 3 and view.count("TRANSACTION ") == 3
    for tx in session.chain.mempool:
        assert tx.tx_id in view and tx.signature in view
