"""Plusieurs blockchains indépendantes : création, consultation, sélection, suppression, isolation des données."""

import gc
import json
import weakref

import pytest

from blockchain import BlockchainError, Wallet
from cli.auto_demo import run_demo
from cli.secrets import collect_secrets
from cli.session import Account, Session, Workspace, create_auto_session
from conftest import scripted_app

# --- Saisies (menu réel à 2 niveaux, aucun raccourci). On démarre dans le menu principal et on entre dans la partie 2. ----

AUTO = lambda name="", count="2": ["2", "1", count, "1", name, ""]                      # configuration automatique
MANUAL = lambda name="", n1="1", n2="2": ["2", "2", "2", n1, "1", "1", "100", n2, "2", "1", "0", "1", name, ""]
LIST = ["3", ""]
SELECT = lambda number: ["4", str(number), ""]
DELETE = lambda number, confirm: ["6", str(number), confirm, ""]
TX = ["5", "2", "1", "1", "2", "5", "", "", "0"]                                          # active > transactions > créer (1 -> 2, 5)
MINE = ["3", "", ""]                                                                       # active > miner (dans le menu actif)


def run(inputs, app_setup=None):
    app, lines = scripted_app(["2"] + inputs + ["0", "0"], 1, legacy=False)
    if app_setup:
        app_setup(app)
    assert app.run() == 0
    return app, "\n".join(lines)


def snapshot(session):
    """Photographie complète et comparable de l'état d'une blockchain."""
    chain = session.chain
    return {"name": session.name, "accounts": [(a.name, a.address, a.signature_type) for a in session.accounts],
            "chain": json.dumps(chain.to_dict(), sort_keys=True),
            "balances": dict(chain.get_balances()), "mempool": [t.tx_id for t in chain.mempool],
            "nonces": {a.address: chain.get_nonce(a.address) for a in session.accounts},
            "history": [r["tx"].tx_id for r in session.tx_history], "last_tx": session.last_tx and session.last_tx.tx_id,
            "difficulty": chain.difficulty}


def two_chains():
    """Application avec deux blockchains créées PAR LE MENU : « Alpha » (auto) puis « Beta » (manuelle, comptes 1 et 2)."""
    app, lines = scripted_app(["2"] + AUTO("Alpha") + MANUAL("Beta") + ["0", "0"], 1, legacy=False)
    assert app.run() == 0
    return app


def continue_session(app, inputs):
    """Rejoue des saisies sur une application existante (même Workspace)."""
    out = []
    new, lines = scripted_app(["2"] + inputs + ["0", "0"], 1, legacy=False)
    new.workspace = app.workspace
    new._no_chain = app._no_chain
    assert new.run() == 0
    return "\n".join(lines)


# --- Test 1 : création de plusieurs blockchains --------------------------------------------------------------------------------

def test_first_auto_then_second_manual_chain_both_exist():
    app, text = run(AUTO("Alpha") + MANUAL("Beta") + LIST)
    ws = app.workspace
    assert ws.names() == ["Alpha", "Beta"] and len(ws) == 2
    assert ws.active.name == "Alpha"                                    # la 1re devient active ; la création de la 2e ne change rien
    assert "Elle est maintenant la blockchain active" in text and "La blockchain active reste « Alpha »" in text
    listing = text.split("BLOCKCHAINS EXISTANTES")[1]
    assert "Alpha *" in listing and "Beta" in listing and "Comptes" in listing and "Blocs" in listing
    alpha, beta = ws.sessions()
    assert len(alpha.accounts) == 2 and [a.name for a in beta.accounts] == ["1", "2"]


def test_default_names_and_duplicate_name_is_refused_and_reasked():
    app, text = run(AUTO("") + AUTO("") + ["2", "1", "2", "1", "blockchain 1", "Gamma", ""])
    assert app.workspace.names() == ["Blockchain 1", "Blockchain 2", "Gamma"]
    assert "déjà utilisé" in text


def test_creation_limit():
    ws = Workspace()
    for i in range(10):
        ws.add(create_auto_session(2, 1), f"B{i}")
    app, text = run(["2", "1", ""], lambda a: setattr(a, "workspace", ws))
    assert len(ws) == 10 and "Nombre maximal de blockchains" in text


# --- Test 2 : indépendance des données ---------------------------------------------------------------------------------------------

def test_two_chains_have_distinct_accounts_keys_balances_blocks_and_no_shared_object():
    app = two_chains()
    alpha, beta = app.workspace.sessions()
    assert not ({a.address for a in alpha.accounts} & {a.address for a in beta.accounts})
    assert alpha.chain.chain_id != beta.chain.chain_id
    shared = [(alpha.accounts, beta.accounts), (alpha.chain, beta.chain), (alpha.chain.chain, beta.chain.chain),
              (alpha.chain.mempool, beta.chain.mempool), (alpha.tx_history, beta.tx_history)]
    for a, b in shared:
        assert a is not b
    assert not ({id(a.wallet) for a in alpha.accounts} & {id(a.wallet) for a in beta.accounts})
    assert [a.name for a in alpha.accounts] == ["Compte 1", "Compte 2"] and [a.name for a in beta.accounts] == ["1", "2"]
    assert sorted(beta.chain.get_balance(a.address) for a in beta.accounts) == [0, 100]
    # lecture « comme à l'écran » : les comptes affichés sont ceux de la blockchain sélectionnée
    text = continue_session(app, ["5", "1", "", "0"])
    assert "COMPTE : Compte 1" in text and "COMPTE : 1" not in text
    text = continue_session(app, SELECT(2) + ["5", "1", "", "0"])
    assert "COMPTE : 1" in text and "COMPTE : 2" in text.split("BLOCKCHAIN ACTIVE : Beta")[1]
    assert "COMPTE : Compte 1" not in text.split("BLOCKCHAIN ACTIVE : Beta")[1]


# --- Test 3 : transaction et minage isolés ------------------------------------------------------------------------------------------------

def test_transaction_and_mining_on_one_chain_leave_the_other_untouched_both_directions():
    app = two_chains()
    alpha, beta = app.workspace.sessions()
    before_beta = snapshot(beta)
    text = continue_session(app, TX + MINE)                                   # Alpha est active
    assert len(alpha.chain.chain) == 2 and alpha.chain.mempool == [] and len(alpha.tx_history) == 1
    assert snapshot(beta) == before_beta                                     # Beta : strictement identique
    continue_session(app, SELECT(2))
    before_alpha = snapshot(alpha)
    continue_session(app, TX + MINE)                                          # Beta est active
    assert len(beta.chain.chain) == 2 and beta.chain.get_balance(beta.accounts[1].address) == 5
    assert snapshot(alpha) == before_alpha                                    # Alpha : identique après les opérations sur Beta
    assert alpha.chain.is_valid() and beta.chain.is_valid()


def test_pending_transaction_and_replay_stay_in_their_own_chain():
    app = two_chains()
    alpha, beta = app.workspace.sessions()
    continue_session(app, TX)                                                  # en attente dans Alpha
    continue_session(app, SELECT(2) + ["5", "2", "5", "", "0"])               # rejeu sur Beta : Beta n'a pas de dernière tx
    assert len(alpha.chain.mempool) == 1 and beta.chain.mempool == [] and beta.last_tx is None and alpha.last_tx is not None
    text = continue_session(app, SELECT(1) + ["5", "2", "5", "", "0"])        # retour sur Alpha : rejeu refusé (doublon)
    assert "transaction dupliquée" in text and len(alpha.chain.mempool) == 1


# --- Test 4 : changement de blockchain active --------------------------------------------------------------------------------------

def test_switching_many_times_always_operates_on_the_selected_chain_without_loss():
    app = two_chains()
    alpha, beta = app.workspace.sessions()
    expected = {"Alpha": 0, "Beta": 0}
    for target in ("Beta", "Alpha", "Alpha", "Beta", "Alpha", "Beta", "Beta"):
        number = app.workspace.names().index(target) + 1
        text = continue_session(app, SELECT(number) + TX)
        assert app.workspace.active.name == target and f"Blockchain active : « {target} »" in text
        expected[target] += 1
        # les transactions s'accumulent uniquement dans la blockchain sélectionnée, rien ne se perd entre deux sélections
        assert len(alpha.chain.mempool) == expected["Alpha"] and len(beta.chain.mempool) == expected["Beta"]
        assert len(alpha.tx_history) == expected["Alpha"] and len(beta.tx_history) == expected["Beta"]
    assert expected == {"Alpha": 3, "Beta": 4}


def test_active_submenu_title_shows_the_active_name():
    app = two_chains()
    text = continue_session(app, SELECT(2) + ["5", "0"])
    assert "BLOCKCHAIN ACTIVE : Beta" in text
    for label in ["Consulter les comptes et les soldes", "Gestion des transactions", "Miner un bloc",
                  "Vérifier l'intégrité de la blockchain", "Exporter la blockchain au format JSON"]:
        assert label in text.split("BLOCKCHAIN ACTIVE : Beta")[1]
    assert "(0-5)" in text.split("BLOCKCHAIN ACTIVE : Beta")[1]


def test_menus_do_not_repeat_functionalities():
    from cli import menus
    top = [label for label, _ in menus.PARTS[1][1]]
    active = [label for label, _ in menus.ACTIVE_ENTRIES]
    assert top == ["Démonstration automatique", "Créer une nouvelle blockchain", "Consulter les blockchains existantes",
                   "Sélectionner une blockchain", "Gérer une blockchain", "Supprimer une blockchain"]
    assert not set(top) & set(active)
    assert len(active) == 5


# --- Test 5 : suppression ----------------------------------------------------------------------------------------------------------------

def test_deleting_a_non_active_chain_keeps_the_others_intact():
    app = two_chains()
    alpha, beta = app.workspace.sessions()
    before = snapshot(alpha)
    ref = weakref.ref(beta)
    text = continue_session(app, DELETE(2, "Beta"))
    assert app.workspace.names() == ["Alpha"] and app.workspace.active is alpha and snapshot(alpha) == before
    assert "supprimée" in text and "les autres blockchains sont inchangées" in text
    del beta
    gc.collect()
    assert ref() is None                                                      # plus aucune référence vers l'instance supprimée


def test_deletion_requires_the_exact_name_and_is_cancellable():
    app = two_chains()
    text = continue_session(app, DELETE(2, "beta"))                           # casse différente : refusé
    assert len(app.workspace) == 2 and "rien n'a été supprimé" in text
    continue_session(app, DELETE(2, ""))
    assert len(app.workspace) == 2
    continue_session(app, ["6", "0"])                                          # annuler au choix du numéro
    assert len(app.workspace) == 2


def test_deleting_the_active_chain_clears_the_selection_cleanly():
    app = two_chains()
    alpha, beta = app.workspace.sessions()
    ref = weakref.ref(alpha)
    text = continue_session(app, DELETE(1, "Alpha"))
    assert app.workspace.active is None and app.workspace.active_id is None and app.workspace.names() == ["Beta"] and "ACTIVE" in text
    assert app.session.chain is None and app.last_tx is None and app.tx_history == []     # aucune référence résiduelle
    del alpha
    gc.collect()
    assert ref() is None
    text = continue_session(app, ["5", ""])                                    # accès refusé : sélectionner ou créer
    assert "Aucune blockchain n'est sélectionnée" in text and "BLOCKCHAIN ACTIVE" not in text
    text = continue_session(app, SELECT(1) + ["5", "1", "", "0"])              # on peut reprendre sur Beta
    assert "COMPTE : 1" in text and app.workspace.active is beta
    continue_session(app, DELETE(1, "Beta"))
    assert len(app.workspace) == 0
    text = continue_session(app, ["5", ""])
    assert "Aucune blockchain n'existe encore" in text


def test_operations_refused_without_active_chain_never_create_one_implicitly():
    app, text = run(["5", ""] + ["4", ""] + ["6", ""] + LIST)
    assert len(app.workspace) == 0 and app.session.chain is None
    assert text.count("Aucune blockchain n'existe encore") >= 3


# --- Test 6 : préservation des fonctionnalités ------------------------------------------------------------------------------------------

def test_demo_message_removed_but_attacks_and_results_unchanged():
    lines = []
    res = run_demo(1, out=lines.append)
    text = "\n".join(lines)
    assert "Toutes les attaques ont été détectées" not in text and "Rappel : code pédagogique" not in text
    assert "Fin de la démonstration" in text and "ATTAQUE 3" in text and "Chaîne valide ? " in text
    assert res["chain_valid"] and res["ecdsa_ok"] and res["eddsa_ok"] and res["replay_rejected"] and res["tampered_rejected"]
    assert not res["tampered_chain_valid"] and res["original_still_valid"] and res["remined_error"]


def test_demo_is_independent_from_custom_blockchains():
    app = two_chains()
    before = [snapshot(s) for s in app.workspace.sessions()]
    text = continue_session(app, ["1", ""])
    assert "COMPTE : Yacine" in text and "Fin de la démonstration" in text
    assert [snapshot(s) for s in app.workspace.sessions()] == before and app.workspace.active.name == "Alpha"


def test_ecdsa_and_eddsa_transactions_signature_check_mining_integrity_export(tmp_path):
    app = two_chains()
    alpha = app.workspace.sessions()[0]
    assert [a.signature_type for a in alpha.accounts] == ["ECDSA", "EdDSA"]
    path = tmp_path / "alpha.json"
    ecdsa_tx = TX                                                              # Compte 1 (ECDSA) -> Compte 2 ; on reste dans le menu actif
    eddsa_tx = ["2", "1", "2", "1", "3", "", "", "0"]                         # Compte 2 (EdDSA) -> Compte 1
    verify = ["2", "2", "1", "1", "n", "", "0"]                              # vérifier la transaction n° 1 de l'historique
    text = continue_session(app, ecdsa_tx + eddsa_tx + verify + MINE)
    assert len(alpha.chain.chain) == 2 and len(alpha.chain.chain[1].transactions) == 2
    assert {t.signature_type for t in alpha.chain.chain[1].transactions} == {"ECDSA", "EdDSA"}
    assert all(t.verify_signature() for t in alpha.chain.chain[1].transactions)
    assert "Les deux vérifications concordent" in text
    text = continue_session(app, ["5", "4", "", "", "0"])                       # vérification directe (tamper : non)
    assert "CHAÎNE VALIDE (2 blocs" in text and "BLOCKCHAIN ACTIVE" in text
    text = continue_session(app, ["5", "5", str(path), "", "0"])
    data = path.read_text(encoding="utf-8")
    exported = json.loads(data)
    beta_addresses = [a.address for a in app.workspace.sessions()[1].accounts]
    assert len(exported["blocks"]) == 2 and not any(addr in data for addr in beta_addresses)
    assert all(a.address in data for a in alpha.accounts)
    for s in app.workspace.sessions():
        for a in s.accounts:
            assert a.wallet.reveal_private_key_hex() not in data


def test_integrity_tamper_option_still_available_after_direct_verification():
    app = two_chains()
    continue_session(app, TX + MINE)
    text = continue_session(app, ["5", "4", "o", "", "0"])
    assert "Résultat : CHAÎNE VALIDE" in text and "Copie altérée : CHAÎNE INVALIDE" in text
    assert "elle est toujours valide" in text and app.workspace.active.chain.is_valid()


def test_default_export_file_is_per_blockchain():
    from cli.chain_modes import default_export_path
    s1, s2 = create_auto_session(2, 1), create_auto_session(2, 1)
    s1.name, s2.name = "Alpha", "Beta 2"
    assert default_export_path(s1) == "blockchain_export_Alpha.json" and default_export_path(s2) == "blockchain_export_Beta_2.json"
    assert default_export_path(Session()) == "blockchain_export.json"


def test_secrets_of_every_blockchain_are_listed_by_chain_and_hidden_by_default():
    app = two_chains()
    items = collect_secrets(app)
    groups = {i.group for i in items}
    assert {"Blockchain « Alpha »", "Blockchain « Beta »"} <= groups
    text = continue_session(app, [])
    for s in app.workspace.sessions():
        for a in s.accounts:
            assert a.wallet.reveal_private_key_hex() not in text


# --- Unités : Workspace ------------------------------------------------------------------------------------------------------------------

def test_workspace_unit_behaviour():
    ws = Workspace()
    a, b = create_auto_session(2, 1), create_auto_session(2, 1)
    ia, ib = ws.add(a, "A"), ws.add(b, "B")
    assert (ia, ib) == (1, 2) and ws.active is None and ws.names() == ["A", "B"]      # ajouter n'active rien
    ws.select(ib)
    assert ws.active is b and ws.identifier_of(a) == ia
    with pytest.raises(BlockchainError):
        ws.add(a, "Z")                                                                   # déjà enregistrée
    with pytest.raises(ValueError):
        ws.add(create_auto_session(2, 1), "a")                                          # nom déjà pris (insensible à la casse)
    with pytest.raises(BlockchainError):
        ws.add(Session(), "vide")
    with pytest.raises(BlockchainError):
        ws.select(99)
    assert ws.remove(ia) is False and ws.active is b
    assert ws.remove(ib) is True and ws.active is None and len(ws) == 0
    c = create_auto_session(2, 1)
    assert ws.add(c, "C") == 3                                                           # un identifiant n'est jamais réutilisé
    with pytest.raises(BlockchainError):
        ws.remove(1)


def test_app_session_property_always_reflects_the_workspace():
    app, _ = scripted_app([], 1, legacy=False)
    assert app.session.chain is None
    s = create_auto_session(2, 1)
    app.session = s                                                                      # compatibilité : enregistre et active
    assert app.workspace.active is s and app.session is s and s.name == "Blockchain 1"
    s2 = create_auto_session(2, 1)
    app.session = s2
    assert app.session is s2 and len(app.workspace) == 2 and s.chain is not None        # l'ancienne n'est PAS perdue
    app.workspace.select(1)
    assert app.session is s


def test_ensure_chain_refuses_every_operation_without_active_chain():
    from cli import chain_modes
    app, lines = scripted_app([], 1, legacy=False)
    assert chain_modes.ensure_chain(app) is False and any("Aucune blockchain" in l for l in lines)
    app.workspace.add(create_auto_session(2, 1), "A")                       # existe mais non sélectionnée
    lines.clear()
    assert chain_modes.ensure_chain(app) is False and any("sélection" in l.lower() for l in lines)
    for mode in (chain_modes.mode_mine, chain_modes.mode_verify, chain_modes.mode_export, chain_modes.mode_accounts):
        mode(app)                                                            # aucun effet, aucune exception
    app.workspace.select(1)
    assert chain_modes.ensure_chain(app) is True
