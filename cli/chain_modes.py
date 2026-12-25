"""
Partie C du menu : création de la blockchain, comptes, transactions, minage, vérification, export JSON.

Aucune règle de validation n'est dupliquée ici : toute transaction passe par ``Blockchain.add_transaction`` et tout
bloc par ``Blockchain.mine_pending_transactions`` (qui valide avant d'ajouter). Ce module pose les questions, appelle
ces fonctions et explique le résultat en français. Les transactions de l'interface sont signées AVEC le chain_id de la
chaîne (hash du Genesis) : elles ne sont pas rejouables sur une autre chaîne.
"""

import os
import re

from blockchain import Blockchain, BlockchainError, InvalidTransactionError
from blockchain.signatures import ECDSA, EDDSA
from blockchain.utils import MAX_AMOUNT

from .session import (MAX_ACCOUNTS, MAX_BALANCE_CLI, MAX_BLOCKCHAINS, MAX_DIFFICULTY_CLI, Account, KeyImportError,
                      Session, create_auto_session, make_wallet, validate_name)

ALGOS = {1: (ECDSA, "ECDSA (secp256k1)"), 2: (EDDSA, "EdDSA (Ed25519)")}
DEFAULT_EXPORT_PATH = "blockchain_export.json"


def default_export_path(session):
    """Fichier d'export par défaut PROPRE à la blockchain (pas de collision entre deux blockchains)."""
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", session.name or "").strip("_")
    return f"blockchain_export_{slug}.json" if slug else DEFAULT_EXPORT_PATH


# --- Outils communs ------------------------------------------------------------------------------------------------

def ensure_chain(app):
    """
    Retourne True s'il y a une blockchain ACTIVE. Sinon refuse avec un message explicatif (jamais de création implicite :
    les blockchains se créent et se sélectionnent dans le menu Gestion et expérimentation de la blockchain).
    """
    if app.workspace.active is not None:
        return True
    explain_no_active(app)
    return False


def explain_no_active(app):
    c = app.console
    if len(app.workspace) == 0:
        c.error("Aucune blockchain n'existe encore : créez-en une (menu Gestion et expérimentation, « Créer une "
                "nouvelle blockchain »).")
    else:
        c.error("Aucune blockchain n'est sélectionnée : choisissez-en une (menu Gestion et expérimentation, "
                "« Sélectionner une blockchain ») ou créez-en une nouvelle.")


def show_accounts(app, session=None):
    """
    Une FICHE VERTICALE par compte (nom, algorithme, adresse et clé publique COMPLÈTES, solde, nonce suivant) : les
    valeurs sont lues dans la blockchain ACTIVE (``app.session``, ou ``session`` si fournie) au moment de l'affichage,
    jamais mémorisées ailleurs. Informations PUBLIQUES seulement : aucune clé privée.
    """
    s = session or app.session
    for a in s.accounts:
        app.console.card(f"COMPTE : {a.name}", [
            ("Nom", a.name), ("Algorithme", a.signature_type), ("Adresse", a.address),
            (f"Clé publique", a.wallet.public_key_hex), ("Solde", s.chain.get_balance(a.address)),
            ("Nonce suivant", s.chain.get_nonce(a.address)), ("En attente", s.pending_count(a.address))])
    app.console.say(f"\nTransactions en attente dans la mempool : {len(s.chain.mempool)}   |   "
                    f"offre totale : {s.chain.total_supply()}   |   blocs : {len(s.chain.chain)}")


def tx_fields(app, tx, status=None):
    """Champs d'une fiche de transaction : valeurs complètes (TX_ID, signature), noms issus de la chaîne active."""
    s = app.session
    fields = [("De", s.label(tx.sender_address)), ("Vers", s.label(tx.recipient)), ("Montant", tx.amount),
              ("Nonce", tx.nonce), ("Algorithme", tx.signature_type)]
    if status is not None:
        fields.append(("Statut", status))
    fields += [("TX_ID", tx.tx_id), ("Signature", tx.signature)]
    if tx.chain_id:
        fields.append(("chain_id", tx.chain_id))
    return fields


def show_tx_cards(app, entries, prefix="TRANSACTION"):
    """Une fiche par transaction ; ``entries`` : [(tx, statut ou None)]."""
    for i, (tx, status) in enumerate(entries, 1):
        app.console.card(f"{prefix} {i}", tx_fields(app, tx, status))


def choose_account(app, prompt):
    """Choix d'un compte par son numéro dans la liste affichée."""
    accounts = app.session.accounts
    for i, a in enumerate(accounts, 1):
        app.console.say(f"  {i}. {a.name:<{20}} {a.signature_type:<6} solde {app.session.chain.get_balance(a.address)}")
    return accounts[app.console.ask_int(prompt, 1, len(accounts)) - 1]


# --- Option 11 : créer une blockchain ------------------------------------------------------------------------

def mode_create(app):
    """
    Crée une NOUVELLE blockchain indépendante (jamais de remplacement) et l'enregistre dans ``app.workspace``. La
    blockchain active n'est pas modifiée ; s'il n'y en avait aucune, la nouvelle devient active.
    """
    c = app.console
    while True:
        choice = c.menu("CRÉER UNE NOUVELLE BLOCKCHAIN",
                        ["Configuration automatique (comptes, clés et soldes générés)",
                         "Configuration manuelle (noms, algorithmes, clés, soldes)"])
        if choice == 0:
            return
        if len(app.workspace) >= MAX_BLOCKCHAINS:
            c.error(f"Nombre maximal de blockchains atteint ({MAX_BLOCKCHAINS}) : supprimez-en une d'abord.")
            return
        try:
            session = (_create_auto if choice == 1 else _create_manual)(app)
            _register(app, session)
        except BlockchainError as exc:
            c.error(f"Création impossible : {exc}")
            continue
        c.pause()
        return


def _register(app, session):
    """Nom de la blockchain (unique), enregistrement, activation seulement s'il n'y avait pas de blockchain active."""
    c = app.console
    ws = app.workspace
    name = c.ask_text(f"Nom de la blockchain [{ws.default_name()}] : ",
                      lambda raw: validate_name(raw or ws.default_name(), ws.names()))
    ws.add(session, name)
    activated = ws.active is None
    if activated:
        ws.select(ws.identifier_of(session))
    c.ok(f"Blockchain « {session.name} » créée ({len(session.accounts)} comptes). "
         + ("Elle est maintenant la blockchain active." if activated else
            f"La blockchain active reste « {ws.active.name} » (menu « Sélectionner une blockchain » pour changer)."))
    show_accounts(app, session)


def _ask_difficulty(app):
    app.console.say(f"Difficulté = nombre de zéros hexadécimaux au début du hash (1 à {MAX_DIFFICULTY_CLI}). "
                    "Chaque zéro supplémentaire multiplie le temps de minage par environ 16.")
    return app.console.ask_int("Difficulté de la Proof of Work", 1, MAX_DIFFICULTY_CLI,
                               default=min(app.difficulty, MAX_DIFFICULTY_CLI))


def _create_auto(app):
    c = app.console
    count = c.ask_int("Nombre de comptes", 2, 10, default=4)
    difficulty = _ask_difficulty(app)
    c.say(f"{count} comptes (ECDSA et EdDSA alternés), soldes aléatoires entre 50 et 200 ; allocations inscrites dans le "
          "bloc Genesis ; clés privées en mémoire, masquées.")
    return create_auto_session(count, difficulty)


def _ask_new_wallet(app, signature_type, taken_addresses):
    """Clé automatique ou importée (saisie masquée). Retourne le Wallet ; refuse les clés invalides/doublons."""
    c = app.console
    mode = c.ask_int("Clés : 1 = générer automatiquement, 2 = importer une clé privée", 1, 2, default=1)
    while mode == 2:
        hint = "entier d, 64 hex, entre 1 et n-1" if signature_type == ECDSA else "graine de 32 octets, 64 hex"
        raw = c.ask_secret(f"Clé privée ({hint}) — saisie masquée, Entrée seule = génération automatique : ")
        if raw == "":
            break
        try:
            wallet = make_wallet(signature_type, raw)
        except KeyImportError as exc:
            c.error(str(exc))
            continue
        if wallet.address in taken_addresses:
            c.error("Cette clé correspond à un compte déjà créé.")
            continue
        c.ok(f"Clé valide. Clé publique dérivée : {wallet.public_key_hex}")
        c.say(f"      Adresse : {wallet.address}")
        return wallet
    return make_wallet(signature_type)


def _create_manual(app):
    c = app.console
    count = c.ask_int("Nombre de comptes", 2, MAX_ACCOUNTS)
    accounts, balances = [], []
    for i in range(1, count + 1):
        c.section(f"Compte {i}/{count}")
        name = c.ask_text("Nom du compte : ", lambda raw: validate_name(raw, [a.name for a in accounts]))
        c.say("Algorithme : 1 = ECDSA (secp256k1), 2 = EdDSA (Ed25519)")
        algo = ALGOS[c.ask_int("Algorithme", 1, 2)][0]
        wallet = _ask_new_wallet(app, algo, {a.address for a in accounts})
        balances.append(c.ask_int(f"Solde initial de {name} (0 = aucun fonds)", 0, MAX_BALANCE_CLI, default=0))
        accounts.append(Account(name, wallet))
    if not any(balances):
        c.error("Au moins un compte doit recevoir des fonds (offre totale > 0).")
        balances[0] = c.ask_int(f"Solde initial de {accounts[0].name}", 1, MAX_BALANCE_CLI)
    difficulty = _ask_difficulty(app)
    session = Session()
    session.reset(accounts, balances, difficulty)
    return session


# --- Option 12 : comptes et soldes ------------------------------------------------------------------------------

def mode_accounts(app):
    c = app.console
    if not ensure_chain(app):
        return
    c.title("COMPTES ET SOLDES (informations publiques)")
    show_accounts(app)
    c.say("\nLes clés privées ne sont jamais affichées ici (consultation explicite : menu Paramètres, « Afficher temporairement les clés privées »).")
    c.pause()


# --- Transactions (options 7 et 13) -----------------------------------------------------------------------------

def _parse_amount(raw):
    if not (raw.isascii() and raw.isdigit()) or int(raw) < 1:
        raise ValueError("Montant invalide : entier strictement positif attendu (ex. 25).")
    if int(raw) > MAX_AMOUNT:
        raise ValueError(f"Montant invalide : maximum {MAX_AMOUNT}.")
    return int(raw)


def _parse_nonce(raw):
    if not (raw.isascii() and raw.isdigit()):
        raise ValueError("Nonce invalide : entier positif ou nul attendu (ou Entrée pour la valeur automatique).")
    return int(raw)


def _resolve_recipient(app, raw):
    """Numéro de la liste, nom, ou adresse complète d'un compte EXISTANT."""
    accounts = app.session.accounts
    if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= len(accounts):
        return accounts[int(raw) - 1]
    account = app.session.by_name(raw) or (app.session.by_address(raw.lower())
                                           if re.fullmatch(r"[0-9a-fA-F]{64}", raw) else None)
    if account is None:
        raise ValueError("Destinataire inexistant : choisissez un numéro, un nom ou une adresse de la liste.")
    return account


def build_transaction(app):
    """
    Dialogue de création : expéditeur, destinataire, montant, nonce (automatique par défaut), puis construction
    et signature avec l'algorithme du compte expéditeur. Retourne la transaction signée, ou None si impossible.
    Ne la soumet PAS à la mempool.
    """
    c, s = app.console, app.session
    c.section("Expéditeur")
    sender = choose_account(app, "Expéditeur (numéro)")
    c.section("Destinataire")
    recipient = c.ask_text("Destinataire (numéro, nom ou adresse) : ", lambda raw: _resolve_recipient(app, raw))
    amount = c.ask_text(f"Montant à transférer (solde de {sender.name} : {s.chain.get_balance(sender.address)}) : ",
                        _parse_amount)
    auto_nonce = s.next_nonce(sender.address)
    c.say(f"Nonce du compte : le prochain nonce attendu est {auto_nonce} (le premier nonce d'un compte est 0 ; "
          "il augmente de 1 à chaque transaction, ce qui empêche le rejeu).")
    nonce = c.ask_text("Nonce (Entrée = automatique) : ", _parse_nonce, default=auto_nonce)
    try:
        tx = sender.wallet.create_transaction(recipient.address, amount, nonce, chain_id=s.chain.chain_id)
    except BlockchainError as exc:
        c.error(f"Transaction impossible : {exc}")
        return None
    app.last_tx = tx
    app.record_tx(tx)
    c.card("TRANSACTION CONSTRUITE ET SIGNÉE", tx_fields(app, tx) +
           [("Signature vérifiée", "OUI (clé publique de l'expéditeur)" if tx.verify_signature() else "NON")])
    c.say("Le nonce empêche le rejeu ; le chain_id est signé : la transaction n'est valable que sur cette chaîne.")
    return tx


def submit_transaction(app, tx):
    """Ajoute à la mempool UNIQUEMENT si la blockchain l'accepte (toutes les règles s'appliquent)."""
    try:
        app.session.chain.add_transaction(tx)
    except InvalidTransactionError as exc:
        app.record_tx(tx, submitted=False, error=str(exc))
        app.console.error(f"Transaction REFUSÉE : {exc}")
        return False
    app.record_tx(tx, submitted=True)
    app.console.ok(f"Transaction acceptée dans la mempool ({len(app.session.chain.mempool)} en attente).")
    return True


def show_mempool(app):
    c, s = app.console, app.session
    if not s.chain.mempool:
        c.say("La mempool est vide.")
        return
    show_tx_cards(app, [(tx, "en attente") for tx in s.chain.mempool])


# --- Option 14 : miner un bloc ----------------------------------------------------------------------------------------

def mode_mine(app):
    c, s = app.console, app.session
    if not ensure_chain(app):
        return
    c.title("MINER UN BLOC")
    chain = s.chain
    if not chain.mempool:
        c.error("La mempool est vide : créez d'abord des transactions (menu Blockchain, « Gestion des transactions »).")
        return
    show_mempool(app)
    c.say(f"Difficulté de la chaîne : {chain.difficulty} (hash commençant par {'0' * chain.difficulty}). "
          "Minage simplifié, un seul mineur, sans récompense.")
    if not c.confirm("Lancer le minage ?", default=True):
        return
    try:
        block, result = chain.mine_pending_transactions()
    except KeyboardInterrupt:
        c.error("Minage interrompu : la chaîne n'a pas changé, les transactions restent en attente.")
        return
    except BlockchainError as exc:
        c.error(f"Minage impossible : {exc}")
        _report_dropped(app)
        return
    types = sorted({tx.signature_type for tx in block.transactions})
    c.section(f"Bloc {block.index} miné et ajouté à la chaîne")
    c.say(f"  Transactions sélectionnées : {len(block.transactions)}")
    c.say(f"  Types de signatures        : {', '.join(types)}")
    c.say(f"  Racine de Merkle           : {block.merkle_root}")
    c.say(f"  Difficulté                 : {block.difficulty}")
    c.say(f"  Nonce de minage trouvé     : {result.nonce}")
    c.say(f"  Tentatives                 : {result.attempts}")
    c.say(f"  Temps de minage            : {result.elapsed * 1000:.1f} ms  ({result.hash_rate:,.0f} hash/s)")
    c.say(f"  Hash du bloc               : {block.hash}")
    c.say(f"  Bloc revérifié (hash, PoW, Merkle, signatures) : {'OUI' if block.verify_integrity() else 'NON'}")
    c.say(f"  Chaîne complète valide     : {'OUI' if chain.is_valid() else 'NON'}")
    _report_dropped(app)
    c.section("Soldes et nonces mis à jour")
    show_accounts(app)
    c.pause()


def _report_dropped(app):
    """Signale les transactions retirées de la mempool parce qu'elles étaient devenues invalides."""
    dropped = app.session.chain.last_dropped
    if dropped:
        app.console.error(f"{len(dropped)} transaction(s) devenue(s) invalide(s) retirée(s) de la mempool :")
        for tx, reason in dropped:
            app.console.say(f"     - {app.session.label(tx.sender_address)} -> {app.session.label(tx.recipient)}, "
                            f"montant {tx.amount}, nonce {tx.nonce} : {reason}")


# --- Option 15 : vérifier la blockchain --------------------------------------------------------------------------------

CHECKS = ["cohérence des index", "chaînage (previous_hash)", "empreintes (hash) des blocs", "difficulté",
          "racines de Merkle", "preuve de travail", "signatures des transactions", "nonces des comptes",
          "soldes (aucun solde négatif)", "absence de transactions dupliquées", "allocations du Genesis"]


def mode_verify(app):
    """Vérification COMPLÈTE directe de la blockchain active (pas de sous-menu) ; le test d'altération reste proposé."""
    c = app.console
    if not ensure_chain(app):
        return
    c.title(f"VÉRIFIER L'INTÉGRITÉ DE LA BLOCKCHAIN : {app.session.name}")
    verify_report(app, app.session.chain)
    if c.confirm("Faire aussi le test d'altération (modifier un bloc d'une COPIE et la revérifier) ?"):
        _tamper_test(app)
    c.pause()


def verify_report(app, chain, title="Résultat"):
    """Vérifie TOUTE la chaîne depuis le Genesis et explique le résultat. Retourne True si valide."""
    c = app.console
    c.section("Contrôles effectués")
    for check in CHECKS:
        c.say(f"  - {check}")
    for b in chain.chain:
        c.card(f"BLOC {b.index}", [("Hash", b.hash), ("Transactions", len(b.transactions)),
                                   ("Intégrité du bloc", "OK" if b.verify_integrity() else "ERREUR")
                                   ] + ([("Racine de Merkle", b.merkle_root)] if b.transactions else []))
    error = chain.validation_error()
    if error is None:
        c.ok(f"{title} : CHAÎNE VALIDE ({len(chain.chain)} blocs, soldes recalculés depuis le Genesis).")
        return True
    c.error(f"{title} : CHAÎNE INVALIDE — {error}")
    return False


def _tamper_test(app):
    c = app.console
    chain = app.session.chain
    blocks = [b for b in chain.chain if b.transactions]
    if not blocks:
        c.error("Aucun bloc contenant des transactions : minez d'abord un bloc (menu Blockchain, « Miner un bloc »).")
        return
    copy = Blockchain.from_dict(chain.to_dict())          # COPIE : la vraie chaîne n'est jamais touchée
    target = copy.chain[blocks[0].index]
    old = target.transactions[0].amount
    target.transactions[0].amount = old + 1
    c.say(f"Copie de la chaîne : le montant de la 1re transaction du bloc {target.index} passe de {old} à {old + 1}.")
    verify_report(app, copy, "Copie altérée")
    c.say("La chaîne d'origine n'a pas été modifiée : "
          + ("elle est toujours valide." if chain.is_valid() else "ATTENTION, elle est invalide."))


# --- Option 16 : export JSON ---------------------------------------------------------------------------------------------------

def mode_export(app):
    c = app.console
    if not ensure_chain(app):
        return
    c.title("EXPORTER LA BLOCKCHAIN (JSON)")
    c.say("Le fichier contient les blocs et les transactions (sender_address, sender_public_key, recipient_address, "
          "tx_id, signature...). Il ne contient NI clé privée NI mempool. Schéma : README, section « Export JSON ».")
    path = c.prompt("Fichier de sortie", default_export_path(app.session))
    if os.path.exists(path) and not c.confirm(f"Le fichier {path} existe déjà : l'ÉCRASER ?"):
        c.say("Export annulé : le fichier existant n'a pas été modifié.")
        return
    try:
        app.session.chain.save(path)
        reloaded = Blockchain.load(path)             # contrôle immédiat : le fichier se relit et se revalide
    except (OSError, BlockchainError) as exc:
        c.error(f"Export impossible : {exc}")
        return
    c.ok(f"Chaîne exportée dans {path} : {len(reloaded.chain)} blocs, format armo-edu-chain/v2, "
         f"relue et revalidée avec succès.")
    c.pause()
