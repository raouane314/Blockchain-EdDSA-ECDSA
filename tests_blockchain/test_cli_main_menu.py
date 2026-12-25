"""Menu unique `python main.py` : accès aux parties A à F, secrets (option 27), transactions (7 à 9), information, lancement."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from blockchain import Blockchain, Wallet
from cli import info, menus
from cli.session import Account, Session
from conftest import scripted_app

ROOT = Path(__file__).resolve().parent.parent


def fixed_session():
    session = Session()
    accounts = [Account("Alice", Wallet("ECDSA")), Account("Bob", Wallet("EdDSA")),
                Account("Carol", Wallet("ECDSA")), Account("Dave", Wallet("EdDSA"))]
    session.reset(accounts, [100, 80, 50, 0], 1)
    return session


def run(inputs, session=None, secret_inputs=None):
    app, lines = scripted_app(inputs, 1)
    if session is not None:
        app.session = session
    assert app.run() == 0
    return app, "\n".join(lines)


def all_secret_texts(app):
    texts = []
    for a in app.session.accounts:
        texts.append(a.wallet.reveal_private_key_hex())
    return texts


# --- Structure du menu -------------------------------------------------------------------------------------------------------------

def run_real(inputs, session=None):
    """Vrai menu à deux niveaux, sans adaptateur de numérotation (``session`` : blockchain déjà active)."""
    app, lines = scripted_app(inputs, 1, legacy=False)
    if session is not None:
        app.session = session
    assert app.run() == 0
    return app, "\n".join(lines)


EXPECTED_SUBMENUS = {
    1: ("COUCHE CRYPTOGRAPHIQUE", ["Arithmétique modulaire", "Opérations sur les courbes elliptiques",
                                   "Algorithmes cryptographiques"]),
    2: ("GESTION ET EXPÉRIMENTATION DE LA BLOCKCHAIN",
        ["Démonstration automatique", "Créer une nouvelle blockchain", "Consulter les blockchains existantes",
         "Sélectionner une blockchain", "Gérer une blockchain", "Supprimer une blockchain"]),
    3: ("DÉMONSTRATIONS DE SÉCURITÉ", ["Réutilisation du nonce ECDSA", "Biais du nonce ECDSA",
                                       "Malléabilité des signatures et Low-S", "Attaque par rejeu",
                                       "Sécurité du nonce EdDSA"]),
    4: ("ÉVALUATION DES PERFORMANCES", ["Mesures rapides", "Mesures complètes", "Comparaison des performances",
                                        "Tailles des clés et signatures", "Débit de validation de la blockchain"]),
    5: ("PARAMÈTRES ET INFORMATIONS", ["Afficher temporairement les clés privées", "Informations sur le projet",
                                       "Informations sur l'environnement et les bibliothèques"]),
}


def test_main_menu_lists_only_the_five_parts():
    _, text = run_real(["0"])
    head = text.split("Votre choix")[0]
    for number, (title, entries) in EXPECTED_SUBMENUS.items():
        assert f"  {number}. {title}" in head
        assert entries[0] not in head                     # le détail est dans le sous-menu
    for expected in ["BLOCKCHAIN ECDSA / EdDSA — PROJET ARMO — M1 SSI", "  0. Quitter", "=" * 56]:
        assert expected in head
    assert "(0-5)" in text and "Au revoir" in text
    assert "TRANSACTIONS SIGNÉES" not in text                  # plus de rubrique indépendante


@pytest.mark.parametrize("part", range(1, 6))
def test_each_submenu_shows_local_numbering_and_returns_to_main(part):
    title, entries = EXPECTED_SUBMENUS[part]
    _, text = run_real([str(part), "0", "0"])
    sub = text.split("Votre choix")[1]
    assert title in sub and "  0. Retour au menu principal" in sub
    for i, label in enumerate(entries, 1):
        assert f"  {i}. {label}" in sub
    assert f"  {len(entries) + 1}. " not in sub
    assert f"(0-{len(entries)})" in text
    assert text.count("1. COUCHE CRYPTOGRAPHIQUE") == 2          # menu principal réaffiché après le retour


def test_submenu_stays_open_after_an_action_and_rejects_bad_choices():
    _, text = run_real(["2", "5", "2", "4", "", "x", "9", "0", "0", "0", "0"], fixed_session())   # transactions > historique
    assert text.count("HISTORIQUE DES TRANSACTIONS") == 1
    assert text.count("  4. Consulter l'historique des transactions") == 2   # sous-menu réaffiché après l'action
    assert text.count("Entrée invalide") == 2 and "Au revoir" in text


def test_transactions_submenu_merges_the_two_old_menus():
    _, text = run_real(["2", "5", "2", "0", "0", "0", "0"], fixed_session())
    sub = text.split("GESTION DES TRANSACTIONS")[1]
    for i, label in enumerate(["Créer, signer et soumettre une transaction", "Vérifier une transaction",
                               "Consulter la mempool (transactions en attente)",
                               "Consulter l'historique des transactions",
                               "Soumettre à nouveau la dernière transaction (test de rejeu)"], 1):
        assert f"  {i}. {label}" in sub
    assert "  0. Retour" in sub and "  6. " not in sub.split("Votre choix")[0]
    assert "TRANSACTIONS SIGNÉES" not in text and "EFFECTUER DES TRANSACTIONS" not in text


def test_action_runs_through_two_levels_without_shortcuts():
    _, text = run_real(["1", "1", "5", "19", "7", "", "0", "0"])
    assert "ARITHMÉTIQUE MODULAIRE" in text and "(a + b) mod n = 3" in text
    _, text = run_real(["5", "2", "", "0", "0"])
    assert "INFORMATIONS SUR LE PROJET" in text
    _, text = run_real(["5", "1", "0", "0"])                                # secrets : aucun en mémoire
    assert "Aucun secret en mémoire" in text


def test_no_flat_number_is_accepted_at_main_level():
    _, text = run_real(["11", "27", "0"])
    assert text.count("Entrée invalide") == 2 and "BLOCKCHAIN" in text


def patch_actions(monkeypatch, replacements):
    """Remplace des actions (par numéro plat du registre ``menus.ACTIONS``) dans les menus réellement affichés."""
    by_function = {menus.ACTIONS[number]: new for number, new in replacements.items()}
    parts = [(title, [(label, by_function.get(func, func)) for label, func in entries])
             for title, entries in menus.PARTS]
    monkeypatch.setattr(menus, "PARTS", parts)


def test_every_option_is_bound_to_a_real_function_and_listed_once():
    assert sorted(menus.ACTIONS) == list(range(1, 39))
    assert all(callable(f) for f in menus.ACTIONS.values())
    labels = [label for _, entries in menus.MENU_SECTIONS for _, label, _ in entries]
    assert len(labels) == len(set(labels)) == 38
    assert not any("debug" in label.lower() or "à venir" in label.lower() for label in labels)


@pytest.mark.parametrize("option", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                                    24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38])
def test_each_option_is_reachable_and_returns_to_the_main_menu(option, monkeypatch):
    # les opérations lourdes sont remplacées par un marqueur : on vérifie ici l'aiguillage, pas leur contenu
    called = []
    heavy = {}
    for number in (10, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26):
        heavy[number] = lambda app, n=number: called.append(n)
    patch_actions(monkeypatch, heavy)
    app, text = run([str(option), "0", "0", "0", "0", "0"])
    assert text.count("Au revoir") == 1
    assert text.count("PROJET ARMO — M1 SSI") >= 1
    if option in heavy:
        assert called == [option]


def test_unexpected_error_and_keyboard_interrupt_do_not_close_the_menu(monkeypatch):
    def boom(app):
        raise RuntimeError("boom")

    def interrupt(app):
        raise KeyboardInterrupt
    patch_actions(monkeypatch, {28: boom, 29: interrupt})
    _, text = run(["28", "29", "0"])
    assert "Erreur inattendue (RuntimeError) : boom" in text and "Opération interrompue" in text
    assert text.count("Votre choix") >= 3 and "Au revoir" in text


def test_invalid_main_choices():
    _, text = run(["x", "99", "-3", "", "0"])
    assert text.count("Entrée invalide") == 4


# --- Secrets : masquage par défaut et consultation temporaire ---------------------------------------------------------------------

def test_default_menus_never_show_account_private_keys():
    session = fixed_session()
    app, text = run(["12", "1", "", "13", "1", "1", "2", "10", "", "", "0", "14", "", "", "15", "1", "", "0", "9", "",
                     "7", "1", "2", "3", "", "n", "", "0"], session)
    for secret in all_secret_texts(app):
        assert secret not in text


def test_option_27_without_secrets_shows_nothing():
    _, text = run(["27", "0"])
    assert "Aucun secret en mémoire" in text and "ATTENTION" in text


def test_option_27_requires_exact_confirmation_word():
    session = fixed_session()
    for answer in ["", "afficher", "oui", "AFFICHER "[:-1] + "X"]:
        app, text = run(["27", answer, "0"], session)
        assert "annulé" in text and "Les secrets restent masqués" in text
        for secret in all_secret_texts(app):
            assert secret not in text


def test_option_27_reveals_selected_secret_then_remasks():
    session = fixed_session()
    alice = session.accounts[0].wallet.reveal_private_key_hex()
    bob = session.accounts[1].wallet.reveal_private_key_hex()
    carol = session.accounts[2].wallet.reveal_private_key_hex()
    app, text = run(["27", "AFFICHER", "1", "0", "12", "", "0"], session)
    assert "ATTENTION" in text
    assert text.count(f">>> Alice (ECDSA) : clé privée : {alice}") == 1
    assert bob not in text and carol not in text                         # un seul secret choisi
    assert "tous les secrets sont de nouveau masqués" in text
    after = text.split("tous les secrets sont de nouveau masqués")[1]
    assert alice not in after                                            # re-masqué ensuite
    assert not any(hasattr(app, name) for name in ("debug", "DEBUG", "show_secrets", "reveal"))


def test_option_27_all_secrets_and_ab_session_secrets():
    app, lines = scripted_app(["3", "msg", "", "6", "msg", "",
                               "27", "AFFICHER", "99", "0"], 1)
    app.run()
    text = "\n".join(lines)
    d = app.ab["ec_keys"][0]
    secret = app.ab["ed_keys"][0]
    assert f"{d:064x}" not in text and secret.hex() not in text           # jusqu'ici masqués
    app2, lines2 = scripted_app([], 1)
    app2.ab.update(app.ab)
    from cli.secrets import collect_secrets
    labels = [i.label for i in collect_secrets(app2)]
    assert any("clé privée d" in label for label in labels) and any("nonce k" in label for label in labels)
    assert any("graine" in label for label in labels) and any("nonce r" in label for label in labels)
    assert repr(collect_secrets(app2)[0]).count(f"{d:064x}") == 0         # le fournisseur n'est pas dans repr


def test_option_27_all_shown_then_ctrl_c_remasks():
    session = fixed_session()
    n = len(session.accounts)
    app, text = run(["27", "AFFICHER", str(n + 1)], session)             # puis fin de saisie (EOF)
    for secret in all_secret_texts(app):
        assert secret in text
    assert "de nouveau masqués" in text and "Au revoir" in text


def test_demo_secrets_are_hidden_until_option_27():
    app, text = run(["17", "", "27", "AFFICHER", "0", "0"])
    values = list(app.demo_secrets.values())
    assert values
    first_consultation = text.index("ATTENTION")
    for value in values:
        assert value not in text[:first_consultation]


def test_crypto_debug_environment_variable_is_ignored(monkeypatch, capsys):
    monkeypatch.setenv("CRYPTO_DEBUG", "1")
    import main
    from cli.console import Console
    console = Console(lambda p="": (_ for _ in ()).throw(EOFError()), lambda *a: None, lambda p="": "")
    assert main.main(["--difficulty", "1"], console=console) == 0
    assert "CRYPTO_DEBUG est ignoré" in capsys.readouterr().out


def test_wallet_repr_hides_private_key():
    w = Wallet("ECDSA")
    assert w.reveal_private_key_hex() not in repr(w) and w.reveal_private_key_hex() not in str(w.__dict__.get("address"))


# --- Option 7, 8, 9 : transactions -----------------------------------------------------------------------------------------------------

def test_opt7_creates_signs_and_submits_with_chain_id():
    session = fixed_session()
    app, text = run(["7", "1", "2", "10", "", "", "", "0"], session)
    tx = session.chain.mempool[0]
    assert tx.chain_id == session.chain.chain_id and tx.verify_signature() and tx.signature_type == "ECDSA"
    assert "Transaction acceptée dans la mempool" in text
    assert app.tx_history[0]["submitted"] is True and app.last_tx is tx


def test_opt7_rejected_transaction_is_reported_and_kept_in_history():
    session = fixed_session()
    app, text = run(["7", "4", "1", "5", "", "", "9", "", "0"], session)      # Dave (solde 0) : refusée
    assert session.chain.mempool == [] and app.tx_history[0]["submitted"] is False
    assert "Transaction REFUSÉE" in text and "refusée" in text


def test_opt7_without_active_blockchain_is_refused_without_implicit_creation():
    app, text = run(["7", "", "0"])
    assert app.session.chain is None and len(app.workspace) == 0
    assert "Aucune blockchain n'existe encore" in text


def test_opt8_verifies_with_both_implementations_and_simulates_tampering():
    session = fixed_session()
    _, text = run(["7", "1", "2", "10", "", "", "", "8", "1", "1", "", "0"], session)
    assert "Vérification (implémentation du projet) : VALIDE" in text
    assert "Vérification (bibliothèque de référence) : VALIDE" in text
    assert "Les deux vérifications concordent" in text
    for label in ["montant modifié", "nonce modifié", "destinataire modifié", "signature modifiée"]:
        assert label in text
    assert text.count("REJETÉE") == 4 and "ACCEPTÉE (anormal)" not in text


def test_opt8_tampering_results_come_from_a_real_verification(monkeypatch):
    from blockchain import Transaction
    session = fixed_session()
    # si la vérification acceptait tout, le menu doit le dire (et non afficher « REJETÉE » par défaut)
    monkeypatch.setattr(Transaction, "verify_signature", lambda self: True)
    _, text = run(["7", "1", "2", "10", "", "n", "", "8", "1", "1", "", "0"], session)
    assert text.count("ACCEPTÉE (anormal)") == 4


def test_opt8_eddsa_transaction_and_reference_cross_check():
    session = fixed_session()
    from cli import tx_modes
    tx = session.accounts[1].wallet.create_transaction(session.accounts[0].address, 5, 0, chain_id=session.chain.chain_id)
    assert tx_modes.reference_verdict(tx) is True
    tx.amount = 6
    assert tx_modes.reference_verdict(tx) is False and tx.verify_signature() is False
    tx.signature = "zz"
    assert tx_modes.reference_verdict(tx) is None


def test_opt8_pasted_json_valid_and_invalid():
    session = fixed_session()
    tx = session.accounts[0].wallet.create_transaction(session.accounts[1].address, 5, 0, chain_id=session.chain.chain_id)
    line = json.dumps(tx.to_export_dict())
    _, text = run(["8", "2", line, "n", "", "0"], session)
    assert "VALIDE" in text and "INVALIDE" not in text.split("Vérification (bibliothèque")[0]
    _, text = run(["8", "2", "pas du json", "", "0"], session)
    assert "Transaction rejetée" in text
    bad = dict(tx.to_export_dict(), amount=999)
    _, text = run(["8", "2", json.dumps(bad), "n", "", "0"], session)
    assert "Transaction rejetée" in text or "INVALIDE" in text


def test_opt8_empty_history_message():
    _, text = run(["8", "1", "", "0"], fixed_session())
    assert "L'historique est vide" in text


def test_opt9_history_shows_statuses():
    session = fixed_session()
    inputs = ["13", "1", "1", "2", "10", "", "", "0",                  # en attente
              "14", "", "",                                            # miné -> confirmée
              "7", "4", "1", "5", "", "",                              # Dave (0) : refusée
              "9", "", "0"]
    app, text = run(inputs, session)
    hist = text.split("HISTORIQUE DES TRANSACTIONS")[1]
    assert "confirmée (bloc 1)" in hist and "refusée" in hist


def test_new_blockchain_keeps_the_history_of_the_active_one():
    session = fixed_session()
    app, _ = run(["7", "1", "2", "10", "", "", "11", "1", "2", "", "", "", "0"], session)
    assert len(app.workspace) == 2 and app.workspace.active is session
    assert len(app.tx_history) == 1 and app.last_tx is not None          # historique et rejeu de la chaîne active intacts
    other = app.workspace.sessions()[1]
    assert other.tx_history == [] and other.last_tx is None              # la nouvelle chaîne a son propre historique vide


def test_manual_new_blockchain_is_independent_of_the_active_one():
    session = fixed_session()
    app, _ = run(["7", "1", "2", "10", "", "",
                  "11", "2", "2", "Zoe", "1", "1", "100", "Yan", "2", "1", "0", "1", "", "", "0"], session)
    other = app.workspace.sessions()[1]
    assert [a.name for a in other.accounts] == ["Zoe", "Yan"] and len(session.accounts) == 4
    assert len(app.tx_history) == 1 and other.tx_history == [] and app.session is session


# --- Parties C : export schéma et chain_id --------------------------------------------------------------------------------------

def test_cli_transactions_carry_chain_id_and_cross_chain_replay_is_refused():
    session = fixed_session()
    run(["13", "1", "1", "2", "10", "", "", "0"], session)
    tx = session.chain.mempool[0]
    other = Blockchain({a.address: 100 for a in session.accounts}, difficulty=1, enforce_chain_id=True)
    from blockchain import InvalidTransactionError
    with pytest.raises(InvalidTransactionError):
        other.add_transaction(tx)


def test_export_file_follows_documented_schema_and_has_no_secrets(tmp_path):
    session = fixed_session()
    path = tmp_path / "chain.json"
    app, _ = run(["13", "1", "1", "2", "10", "", "", "0", "14", "", "", "16", str(path), "", "0"], session)
    data = json.loads(path.read_text(encoding="utf-8"))
    tx = data["blocks"][1]["transactions"][0]
    for key in ("sender_address", "sender_public_key", "recipient_address", "amount", "nonce", "timestamp",
                "signature_type", "signature", "version", "tx_id", "chain_id"):
        assert key in tx
    text = path.read_text(encoding="utf-8")
    for secret in all_secret_texts(app):
        assert secret not in text
    assert "mempool" not in data and Blockchain.load(path).is_valid()


def test_export_overwrite_requires_confirmation(tmp_path):
    session = fixed_session()
    path = tmp_path / "chain.json"
    path.write_text("ancien contenu", encoding="utf-8")
    _, text = run(["16", str(path), "n", "0"], session)
    assert "annulé" in text and path.read_text(encoding="utf-8") == "ancien contenu"
    run(["16", str(path), "o", "", "0"], session)
    assert Blockchain.load(path).is_valid()


def test_mining_reports_transactions_dropped_from_mempool():
    from cli import chain_modes
    session = fixed_session()
    alice, bob = session.accounts[:2]
    tx = alice.wallet.create_transaction(bob.address, 5, 0, chain_id=session.chain.chain_id)
    session.chain.last_dropped = [(tx, "solde insuffisant")]
    app, lines = scripted_app([], 1)
    app.session = session
    chain_modes._report_dropped(app)
    text = "\n".join(lines)
    assert "1 transaction(s) devenue(s) invalide(s) retirée(s)" in text and "solde insuffisant" in text and "Alice" in text


# --- Informations ---------------------------------------------------------------------------------------------------------------------

def test_opt28_and_opt29_content():
    _, text = run(["28", "", "29", "", "0"])
    for expected in ["PROJET ARMO", "from scratch", "PÉDAGOGIQUE", "Python", "cryptography", "Système", "Encodage",
                     "Répétitions bench"]:
        assert expected in text
    assert info._version("paquet-inexistant-xyz") == "non installé"


# --- Lancement réel ----------------------------------------------------------------------------------------------------------------------

def run_script(script, args=(), stdin="", env_extra=None):
    import os
    env = dict(os.environ, PYTHONIOENCODING="cp1252")                    # simule une console non UTF-8
    env.update(env_extra or {})
    return subprocess.run([sys.executable, str(ROOT / script), *args], input=stdin.encode("utf-8"), capture_output=True, timeout=180,
                          cwd=ROOT, env=env)


def test_python_main_py_launches_unique_menu_with_utf8():
    proc = run_script("main.py", ["--difficulty", "1"], "0\n")
    out = proc.stdout.decode("utf-8")
    assert proc.returncode == 0, proc.stderr
    assert "BLOCKCHAIN ECDSA / EdDSA — PROJET ARMO — M1 SSI" in out and "5. PARAMÈTRES ET INFORMATIONS" in out
    assert "Au revoir" in out and b"Traceback" not in proc.stderr


def test_main_py_access_to_each_part_through_stdin():
    stdin = "\n".join(["1", "1", "5", "19", "7", "", "0", "2", "3", "", "0", "5", "2", "", "0", "0"]) + "\n"
    proc = run_script("main.py", ["--difficulty", "1"], stdin)
    out = proc.stdout.decode("utf-8")
    assert proc.returncode == 0 and "ARITHMÉTIQUE MODULAIRE" in out and "INFORMATIONS SUR LE PROJET" in out
    assert "BLOCKCHAINS EXISTANTES" in out and "Aucune blockchain n'existe encore" in out


def test_main_py_closed_input_and_bad_arguments():
    proc = run_script("main.py", [], "")
    assert proc.returncode == 0 and b"Au revoir" in proc.stdout
    proc = run_script("main.py", ["--difficulty", "9"])
    assert proc.returncode == 2 and b"entre 1 et 5" in proc.stderr


def test_main_py_auto_option():
    proc = run_script("main.py", ["--auto", "--difficulty", "1"])
    assert proc.returncode == 0 and "Chaîne valide : True" in proc.stdout.decode("utf-8")


def test_no_second_independent_main_menu():
    text = (ROOT / "demo_blockchain.py").read_text(encoding="utf-8")
    assert "App(" not in text and "from main import" in text
    main_text = (ROOT / "main.py").read_text(encoding="utf-8")
    assert "CRYPTO_DEBUG" in main_text and "DEBUG =" not in main_text


# --- Couche cryptographique : trois modules, sous-menu « Algorithmes cryptographiques » ----------------------------------------------

ALGORITHM_LABELS = ["Générer une paire de clés ECDSA", "Signer un message avec ECDSA", "Vérifier une signature ECDSA",
                    "Générer une paire de clés Ed25519", "Signer un message avec Ed25519",
                    "Vérifier une signature Ed25519",
                    "Comparer scratch / bibliothèque : conformité et tailles", "Benchmarks : temps d'exécution"]


def test_algorithms_submenu_restores_the_old_presentation_numbered_2_to_9():
    _, text = run_real(["1", "3", "0", "0", "0"])
    sub = text.split("ALGORITHMES CRYPTOGRAPHIQUES")[1]
    for i, label in enumerate(ALGORITHM_LABELS, 2):
        assert f"  {i}. {label}" in sub
    for header in ("ECDSA / secp256k1", "Ed25519 (EdDSA, RFC 8032)", "ANALYSE"):
        assert f"\n{header}\n" in sub
    assert "  1. " not in sub.split("Votre choix")[0] and "\n0. Retour\n" in sub and "(0-9)" in sub
    assert sub.index("ECDSA / secp256k1") < sub.index("Ed25519 (EdDSA") < sub.index("ANALYSE")
    assert text.count("  3. Algorithmes cryptographiques") == 2         # sous-menu de la partie réaffiché au retour
    assert [label for label, _ in menus.ALGORITHMS] == ALGORITHM_LABELS


def test_algorithms_submenu_runs_each_feature_and_stays_open():
    # 8 = comparaison avec la bibliothèque ; 2 = génération de clés ECDSA (Entrée = aléatoire) ; 1 = choix refusé
    _, text = run_real(["1", "3", "8", "", "2", "", "", "1", "0", "0", "0"])
    assert "contrôles réussis" in text and "GÉNÉRATION D'UNE PAIRE DE CLÉS ECDSA" in text
    assert "Choix invalide : entrez 0 ou un numéro de 2 à 9" in text
    assert text.count("ALGORITHMES CRYPTOGRAPHIQUES") == 4


def test_benchmarks_entry_runs_the_quick_measurements(monkeypatch):
    called = []
    monkeypatch.setattr(menus.performance, "run_quick", lambda console: called.append(console))
    _, text = run_real(["1", "3", "9", "", "0", "0", "0"])
    assert len(called) == 1


def test_crypto_part_has_exactly_three_modules():
    entries = menus.PARTS[0][1]
    assert [label for label, _ in entries] == ["Arithmétique modulaire", "Opérations sur les courbes elliptiques",
                                               "Algorithmes cryptographiques"]


def test_algorithm_entries_call_the_existing_functions():
    from cli import crypto_modes
    funcs = [f for _, f in menus.ALGORITHMS]
    assert funcs[0] is crypto_modes.ecdsa_generate and funcs[3] is crypto_modes.eddsa_generate
    assert funcs[6] is crypto_modes.mode_compare
    assert crypto_modes.mode_ecdsa_keys and crypto_modes.mode_eddsa_sign_verify          # fonctions conservées
    assert menus.PARTS[0][1][0][1] is crypto_modes.mode_modular


def test_curves_module_reachable_from_real_menu():
    _, text = run_real(["1", "2", "1", "6", "", "", "", "", "0", "0", "0", "0"])
    assert "OPÉRATIONS SUR LES COURBES ELLIPTIQUES" in text and "Doublement 2P" in text
