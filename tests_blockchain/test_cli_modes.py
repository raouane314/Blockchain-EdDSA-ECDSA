"""Tests de l'application interactive : chaque option du menu, avec un utilisateur simulé (saisies scriptées)."""

import json
import re

import pytest

from blockchain import Blockchain, Wallet
from cli.session import Account, Session
from conftest import scripted_app


def fixed_session(difficulty=1):
    """Session déterministe : Alice (ECDSA) 100, Bob (EdDSA) 80, Carol (ECDSA) 50, Dave (EdDSA) 0."""
    session = Session()
    accounts = [Account("Alice", Wallet("ECDSA")), Account("Bob", Wallet("EdDSA")),
                Account("Carol", Wallet("ECDSA")), Account("Dave", Wallet("EdDSA"))]
    session.reset(accounts, [100, 80, 50, 0], difficulty)
    return session


def run(inputs, session=None, difficulty=1):
    app, lines = scripted_app(inputs, difficulty)
    if session is not None:
        app.session = session
    code = app.run()
    assert code == 0
    return app, "\n".join(lines)


def assert_no_private_keys(session, text):
    for account in session.accounts:
        key = account.wallet._private_key
        assert (format(key, "064x") if isinstance(key, int) else key.hex()) not in text


# --- Menu principal ------------------------------------------------------------------------------------------------------------

def test_main_menu_lists_all_parts_and_quits():
    app, text = run(["0"])
    for label in ["1. COUCHE CRYPTOGRAPHIQUE", "2. GESTION ET EXPÉRIMENTATION DE LA BLOCKCHAIN",
                  "3. DÉMONSTRATIONS DE SÉCURITÉ", "4. ÉVALUATION DES PERFORMANCES", "5. PARAMÈTRES ET INFORMATIONS",
                  "0. Quitter", "Au revoir"]:
        assert label in text
    assert "TRANSACTIONS SIGNÉES" not in text and "6. " not in text          # plus de rubrique indépendante


def test_invalid_main_menu_choices_are_refused_then_quit():
    _, text = run(["x", "99", "-1", "", "0"])
    assert text.count("Entrée invalide") == 4


def test_closed_input_quits_cleanly():
    app, text = run([])
    assert "Au revoir" in text


def test_unexpected_exception_does_not_close_the_menu(monkeypatch):
    import cli.menus
    monkeypatch.setattr(cli.menus, "run_demo", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    _, text = run(["10", "0"])
    assert "Erreur inattendue (RuntimeError) : boom" in text and "Au revoir" in text


# --- Mode 1 : démonstration automatique ---------------------------------------------------------------------------------------

def test_opt10_runs_the_original_scenario():
    _, text = run(["10", "", "0"])
    assert "Fin de la démonstration" in text and "Signature ECDSA valide : True" in text
    assert "Signature EdDSA valide : True" in text and "Chaîne valide : True" in text


# --- Mode 2 : création ---------------------------------------------------------------------------------------------------------------

def test_opt11_automatic_configuration():
    app, text = run(["11", "1", "3", "2", "", "0"])               # 3 comptes, difficulté 2
    chain = app.session.chain
    assert len(app.session.accounts) == 3 and chain.difficulty == 2 and chain.is_valid()
    assert {a.signature_type for a in app.session.accounts} == {"ECDSA", "EdDSA"}
    assert_no_private_keys(app.session, text)


def test_opt11_manual_configuration_names_algorithms_balances():
    inputs = ["11", "2", "2",
              "Zoe", "1", "1", "100",            # nom, ECDSA, clé automatique, solde
              "Yan", "2", "1", "0",              # EdDSA, aucun fonds
              "3", "", "0"]
    app, text = run(inputs)
    zoe, yan = app.session.accounts
    assert (zoe.name, zoe.signature_type, yan.name, yan.signature_type) == ("Zoe", "ECDSA", "Yan", "EdDSA")
    chain = app.session.chain
    assert (chain.get_balance(zoe.address), chain.get_balance(yan.address), chain.total_supply()) == (100, 0, 100)
    assert chain.difficulty == 3 and chain.chain[0].allocations == {zoe.address: 100}      # allocations dans le Genesis


def test_opt11_manual_rejects_bad_and_duplicate_names_and_requires_funds():
    inputs = ["11", "2", "2", "", "Zoe<", "Zoe", "1", "1", "0",
              "zoe", "Yan", "2", "1", "0",
              "7",                                # aucun fonds : refusé, on redemande le solde du 1er compte
              "1", "", "0"]
    app, text = run(inputs)
    assert "Le nom ne peut pas être vide" in text and "Caractères autorisés" in text and "déjà utilisé" in text
    assert "Au moins un compte doit recevoir des fonds" in text
    assert app.session.chain.get_balance(app.session.accounts[0].address) == 7


def test_opt11_import_valid_and_invalid_private_keys():
    d = 0xABCDEF1234567890
    seed = bytes(range(1, 33))
    inputs = ["11", "2", "2",
              "Imp1", "1", "2", "zz", format(ec_n(), "064x"), format(d, "064x"), "50",     # 2 clés refusées puis valide
              "Imp2", "2", "2", seed.hex(), "30",
              "1", "", "0"]
    app, text = run(inputs)
    a1, a2 = app.session.accounts
    assert a1.address == Wallet("ECDSA", d).address and a2.address == Wallet("EdDSA", seed).address
    assert "Format invalide" in text and "entre 1 et n-1" in text and "Clé valide" in text
    assert format(d, "064x") not in text and seed.hex() not in text              # saisies masquées, jamais réaffichées
    assert app.session.chain.total_supply() == 80


def ec_n():
    from crypto_layer.elliptic_curve import N
    return N


def test_opt11_import_duplicate_key_rejected_and_empty_means_automatic():
    key = format(12345, "064x")
    inputs = ["11", "2", "2",
              "A", "1", "2", key, "10",
              "B", "1", "2", key, "", "10",    # même clé refusée, puis Entrée = génération automatique
              "1", "", "0"]
    app, text = run(inputs)
    a, b = app.session.accounts
    assert "déjà créé" in text and a.address != b.address and app.session.chain.is_valid()


def test_opt11_creating_a_chain_never_replaces_the_existing_one():
    session = fixed_session()
    old_chain = session.chain
    app, text = run(["11", "1", "2", "", "Seconde", "", "0"], session)    # 2 comptes, difficulté par défaut, nom « Seconde »
    assert len(app.workspace) == 2 and app.workspace.active is session and session.chain is old_chain
    assert [s.name for s in app.workspace.sessions()][1] == "Seconde" and "REMPLACÉE" not in text
    assert "La blockchain active reste" in text


# --- Mode 3 : transactions --------------------------------------------------------------------------------------------------------------

def test_opt13_creates_signs_and_queues_a_transaction():
    session = fixed_session()
    app, text = run(["13", "1", "1", "2", "10", "", "", "2", "", "0", "0"], session)
    chain = app.session.chain
    assert len(chain.mempool) == 1
    tx = chain.mempool[0]
    alice, bob = session.accounts[0], session.accounts[1]
    assert (tx.sender, tx.recipient, tx.amount, tx.nonce, tx.signature_type) == (
        alice.wallet.public_key_hex, bob.address, 10, 0, "ECDSA")
    assert re.search(r"Signature vérifiée\s*: OUI", text)
    assert "Transaction acceptée dans la mempool" in text
    assert chain.get_balance(alice.address) == 100                  # solde confirmé inchangé tant que non miné
    assert_no_private_keys(session, text)


def test_opt13_recipient_by_name_and_by_address_and_unknown_recipient():
    session = fixed_session()
    bob, carol = session.accounts[1], session.accounts[2]
    app, text = run(["13", "1", "1", "Zorro", "99", "bob", "5", "", "",
                     "1", "1", carol.address, "5", "", "", "0", "0"], session)
    assert "Destinataire inexistant" in text
    assert [(t.recipient, t.nonce) for t in app.session.chain.mempool] == [(bob.address, 0), (carol.address, 1)]


def test_opt13_invalid_amounts_are_refused_before_signing():
    session = fixed_session()
    _, text = run(["13", "1", "1", "2", "abc", "0", "-5", "1.5", "", "12", "", "", "0", "0"], session)
    assert text.count("Montant invalide") == 5
    assert len(session.chain.mempool) == 1


def test_opt13_insufficient_balance_refused():
    session = fixed_session()
    app, text = run(["13", "1", "4", "1", "5", "", "", "0", "0"], session)      # Dave (solde 0) paie 5
    assert "Transaction REFUSÉE" in text and "solde insuffisant" in text
    assert session.chain.mempool == []
    app, text = run(["13", "1", "1", "2", "101", "", "", "0", "0"], session)    # Alice : 101 > 100
    assert "solde insuffisant (100 disponible, 101 demandé)" in text and session.chain.mempool == []


def test_opt13_manual_nonce_is_validated_by_chain_rules():
    session = fixed_session()
    _, text = run(["13", "1", "1", "2", "5", "7", "", "0", "0"], session)        # nonce 7 : trou
    assert "trop grand" in text and session.chain.mempool == []
    _, text = run(["13", "1", "1", "2", "5", "abc", "0", "", "0", "0"], session)  # « abc » refusé ; nonce 0 correct
    assert "Nonce invalide" in text and len(session.chain.mempool) == 1


def test_opt13_automatic_nonce_counts_pending_transactions():
    session = fixed_session()
    run(["13", "1", "1", "2", "1", "", "", "1", "1", "2", "1", "", "", "1", "1", "3", "1", "", "", "0", "0"], session)
    assert [t.nonce for t in session.chain.mempool] == [0, 1, 2]
    assert session.next_nonce(session.accounts[0].address) == 3


def test_opt13_resubmitting_same_transaction_is_refused_in_mempool_and_after_mining():
    session = fixed_session()
    _, text = run(["13", "1", "1", "2", "10", "", "", "3", "", "0", "0"], session)    # rejeu dans la mempool
    assert "transaction dupliquée" in text and len(session.chain.mempool) == 1
    run(["14", "", "", "0"], session)                                                  # minage
    _, text = run(["13", "3", "", "0", "0"], session)          # la dernière transaction appartient à la blockchain active
    assert "transaction dupliquée (déjà confirmée)" in text and len(session.chain.mempool) == 0


def test_opt13_replay_after_mining_in_same_session():
    session = fixed_session()
    inputs = ["13", "1", "1", "2", "10", "", "", "0",          # transaction Alice -> Bob
              "14", "", "",                                    # minage
              "13", "3", "",                                   # rejeu de la même transaction : doublon confirmé
              "1", "1", "2", "5", "0", "", "0", "0"]          # autre transaction, MÊME nonce 0 : nonce consommé
    app, lines = scripted_app(inputs, 1)
    app.session = session
    app.run()
    text = "\n".join(lines)
    assert "transaction dupliquée (déjà confirmée)" in text
    assert "nonce 0 déjà consommé, attendu 1 (rejeu ou double dépense)" in text
    assert session.chain.get_balance(session.accounts[1].address) == 90 and session.chain.mempool == []


def test_blockchain_operations_are_refused_without_an_active_blockchain():
    app, text = run(["34", "", "0"])                                      # « Gérer une blockchain » sans blockchain
    assert "Aucune blockchain n'existe encore" in text and "BLOCKCHAIN ACTIVE" not in text
    assert app.session.chain is None and len(app.workspace) == 0          # aucune création implicite


# --- Mode 4 : comptes --------------------------------------------------------------------------------------------------------------------

def test_opt12_shows_public_information_only():
    session = fixed_session()
    app, text = run(["12", "", "0"], session)
    for header in ["COMPTE : Alice", "Nom ", "Algorithme", "Adresse ", "Clé publique", "Solde ", "Nonce suivant"]:
        assert header in text
    assert "Transactions en attente dans la mempool : 0" in text
    assert session.accounts[1].address in text and session.accounts[1].wallet.public_key_hex in text   # détail complet
    assert_no_private_keys(session, text)


def test_opt12_one_vertical_card_per_account_with_full_values():
    session = fixed_session()
    _, text = run(["12", "", "0"], session)
    assert text.count("COMPTE : ") == 4
    for a in session.accounts:                                       # adresse et clé publique COMPLÈTES, jamais abrégées
        assert f"Adresse          : {a.address}" in text and f"Clé publique     : {a.wallet.public_key_hex}" in text
    assert "…" not in text.split("COMPTE : Alice")[1].split("Transactions en attente")[0]


# --- Mode 5 : minage --------------------------------------------------------------------------------------------------------------------

def test_opt14_mines_mixed_block_and_updates_balances_and_nonces():
    session = fixed_session()
    alice, bob, carol, dave = (a.address for a in session.accounts)
    app, text = run(["13", "1", "1", "2", "30", "", "",              # Alice (ECDSA) -> Bob (EdDSA) 30
                     "1", "2", "3", "25", "", "",                   # Bob (EdDSA) -> Carol (ECDSA) 25
                     "1", "3", "4", "5", "", "", "0",
                     "14", "", "", "0"], session)
    chain = session.chain
    assert len(chain.chain) == 2 and chain.mempool == []
    assert [chain.get_balance(x) for x in (alice, bob, carol, dave)] == [70, 85, 70, 5]
    assert [chain.get_nonce(x) for x in (alice, bob, carol, dave)] == [1, 1, 1, 0]
    block = chain.chain[1]
    assert {t.signature_type for t in block.transactions} == {"ECDSA", "EdDSA"}
    for expected in ["Transactions sélectionnées : 3", "ECDSA, EdDSA", f"Racine de Merkle           : {block.merkle_root}",
                     "Difficulté                 : 1", "Nonce de minage trouvé", "Tentatives", "Temps de minage",
                     f"Hash du bloc               : {block.hash}", "Chaîne complète valide     : OUI",
                     "Bloc revérifié (hash, PoW, Merkle, signatures) : OUI"]:
        assert expected in text
    assert block.hash.startswith("0") and chain.total_supply() == 230 and chain.is_valid()


def test_opt14_empty_mempool_refused_and_user_can_cancel():
    session = fixed_session()
    _, text = run(["14", "0"], session)
    assert "La mempool est vide" in text and len(session.chain.chain) == 1
    run(["13", "1", "1", "2", "1", "", "", "0"], session)
    _, text = run(["14", "n", "0"], session)                          # annulation : rien n'est miné
    assert len(session.chain.chain) == 1 and len(session.chain.mempool) == 1


def test_opt14_interrupted_mining_leaves_chain_unchanged(monkeypatch):
    session = fixed_session()
    run(["13", "1", "1", "2", "1", "", "", "0"], session)

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(session.chain, "mine_pending_transactions", interrupted)
    _, text = run(["14", "", "0"], session)
    assert "Minage interrompu" in text and len(session.chain.chain) == 1 and len(session.chain.mempool) == 1


# --- Mode 6 : vérification ---------------------------------------------------------------------------------------------------------------

def mined_session():
    session = fixed_session()
    run(["13", "1", "1", "2", "30", "", "", "1", "2", "3", "25", "", "", "0", "14", "", "", "0"], session)
    assert len(session.chain.chain) == 2
    return session


def test_opt15_valid_chain_report():
    session = mined_session()
    _, text = run(["15", "1", "", "0", "0"], session)
    assert "CHAÎNE VALIDE (2 blocs" in text
    for check in ["cohérence des index", "chaînage", "empreintes", "racines de Merkle", "preuve de travail",
                  "signatures des transactions", "nonces des comptes", "soldes", "transactions dupliquées"]:
        assert check in text


def test_opt15_detects_tampering_with_explanation():
    session = mined_session()
    session.chain.chain[1].transactions[0].amount = 1
    _, text = run(["15", "1", "", "0", "0"], session)
    assert "CHAÎNE INVALIDE" in text and "racine de Merkle incohérente" in text and "ERREUR" in text


def test_opt15_tamper_test_uses_a_copy_and_leaves_real_chain_valid():
    session = mined_session()
    _, text = run(["15", "o", "", "0"], session)                       # vérification directe puis test d'altération
    assert "Résultat : CHAÎNE VALIDE" in text and "Copie altérée : CHAÎNE INVALIDE" in text
    assert "elle est toujours valide" in text and session.chain.is_valid()
    _, text = run(["15", "o", "", "0"], fixed_session())               # aucun bloc avec transactions
    assert "minez d'abord un bloc" in text


def test_opt15_export_contains_no_private_key_and_reloads(tmp_path):
    session = mined_session()
    path = tmp_path / "out.json"
    _, text = run(["16", str(path), "", "0"], session)
    content = path.read_text(encoding="utf-8")
    assert_no_private_keys(session, content)
    assert "private" not in content.lower() and "secret" not in content.lower()
    loaded = Blockchain.load(path)
    assert loaded.is_valid() and loaded.get_balances() == session.chain.get_balances()
    assert json.loads(content)["format"] == "armo-edu-chain/v2"
    _, text = run(["16", str(tmp_path / "no" / "dir" / "x.json"), "", "0"], session)
    assert "Export impossible" in text


# --- Parties D et E depuis le menu -------------------------------------------------------------------------------------------------

def test_security_demos_are_direct_menu_entries_with_five_stages():
    _, text = run(["17", "", "20", "", "0"])
    for stage in ["[1/5] PRINCIPE", "[2/5] SCÉNARIO D'ATTAQUE", "[3/5] RÉSULTAT OBTENU", "[4/5] CONTRE-MESURE",
                  "[5/5] RÉSULTAT APRÈS PROTECTION"]:
        assert stage in text
    assert "REFUSÉE" in text and "Clé privée retrouvée" in text


def test_fast_performance_profile_from_menu():
    _, text = run(["22", "", "0"])
    for expected in ["KeyGen (ms)", "Signature (ms)", "Vérif. (ms)", "Débit de validation", "ECDSA seul", "EdDSA seul",
                     "Mixte ECDSA + EdDSA", "tx/s", "ECDSA from scratch", "Médiane", "Conclusions automatiques"]:
        assert expected in text


# --- Intégrité globale et secrets ------------------------------------------------------------------------------------------------------------

def test_full_session_keeps_chain_valid_and_never_prints_private_keys():
    session = fixed_session()
    app, text = run(["12", "", "13", "1", "1", "2", "10", "", "", "1", "2", "1", "3", "", "", "0",
                     "14", "", "", "13", "1", "3", "1", "7", "", "", "0", "14", "", "", "15", "1", "", "0"], session)
    assert session.chain.is_valid() and len(session.chain.chain) == 3 and session.chain.total_supply() == 230
    assert_no_private_keys(session, text)
