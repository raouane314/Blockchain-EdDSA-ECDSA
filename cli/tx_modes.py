"""
Gestion des transactions (menu Blockchain) : créer/signer/soumettre, vérifier, mempool, historique, rejeu.

La vérification utilise l'implémentation du projet ET, en recoupement, la bibliothèque de référence
(``cryptography``) : les deux doivent donner le même verdict.
"""

import json

from blockchain import BlockchainError, Transaction
from blockchain.utils import short
from reference import ecdsa_reference, eddsa_reference

from . import chain_modes


def reference_verdict(tx):
    """Vérifie la signature avec la bibliothèque de référence. Retourne True/False, ou None si indéterminé."""
    try:
        payload = tx.signing_payload()
        sig = bytes.fromhex(tx.signature)
        pub = bytes.fromhex(tx.sender)
        if tx.signature_type == "ECDSA":
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            return ecdsa_reference.verify(ecdsa_reference.public_key_from_bytes(pub), payload,
                                          ecdsa_reference.rs_to_der(r, s))
        return eddsa_reference.verify(eddsa_reference.public_key_from_raw(pub), payload, sig)
    except Exception:                                   # entrée mal formée : indéterminé, jamais de plantage
        return None


def _verdict_text(value):
    return {True: "VALIDE", False: "INVALIDE", None: "indéterminé (format incorrect)"}[value]


def mode_create_tx(app):
    """Créer, signer ET soumettre une transaction (une seule fonction de création : ``build_transaction``)."""
    c = app.console
    if not chain_modes.ensure_chain(app):
        return
    c.title("CRÉER, SIGNER ET SOUMETTRE UNE TRANSACTION")
    tx = chain_modes.build_transaction(app)
    if tx is not None:
        chain_modes.submit_transaction(app, tx)
    c.pause()


def mode_mempool(app):
    """Consulter la mempool (transactions en attente)."""
    c = app.console
    if not chain_modes.ensure_chain(app):
        return
    c.title("MEMPOOL (TRANSACTIONS EN ATTENTE)")
    chain_modes.show_mempool(app)
    c.pause()


def mode_replay(app):
    """Soumettre à nouveau la dernière transaction : la blockchain doit la refuser (nonce / doublon)."""
    c = app.console
    if not chain_modes.ensure_chain(app):
        return
    c.title("TEST DE REJEU")
    if app.last_tx is None:
        c.error("Aucune transaction n'a encore été créée dans cette session.")
    else:
        chain_modes.submit_transaction(app, app.last_tx)
    c.pause()


# Entrées du sous-menu GESTION DES TRANSACTIONS (libellé, fonction) : le menu lui-même est affiché par ``menus.py``.
TRANSACTION_ENTRIES = []                      # rempli en fin de module (les fonctions doivent exister)


def _choose_tx(app):
    """Transaction à vérifier : de l'historique, ou collée au format d'export JSON."""
    c = app.console
    choice = c.menu("SOURCE DE LA TRANSACTION",
                    ["Une transaction de l'historique de la session", "Coller une transaction au format JSON d'export"])
    if choice == 0:
        return None
    if choice == 1:
        if not app.tx_history:
            c.error("L'historique est vide : créez d'abord une transaction (menu Gestion des transactions, « Créer, signer et soumettre une transaction »).")
            return None
        for i, rec in enumerate(app.tx_history, 1):
            t = rec["tx"]
            c.say(f"  {i}. {app.session.label(t.sender_address)} -> {app.session.label(t.recipient)} "
                  f"montant {t.amount} nonce {t.nonce} ({t.signature_type})")
        return app.tx_history[c.ask_int("Numéro", 1, len(app.tx_history)) - 1]["tx"]
    raw = c.ask("Collez le JSON sur UNE ligne : ")
    try:
        return Transaction.from_export_dict(json.loads(raw))
    except (ValueError, TypeError, BlockchainError) as exc:
        c.error(f"Transaction rejetée : {exc}")
        return None


def mode_verify_tx(app):
    """Option 8 : vérifier une transaction, avec simulations d'altération sur COPIE."""
    c = app.console
    c.title("VÉRIFIER UNE TRANSACTION")
    tx = _choose_tx(app)
    if tx is None:
        return
    own, ref = tx.verify_signature(), reference_verdict(tx)
    c.say(f"  Algorithme : {tx.signature_type}   montant : {tx.amount}   nonce : {tx.nonce}")
    c.say(f"  Vérification (implémentation du projet) : {_verdict_text(own)}")
    c.say(f"  Vérification (bibliothèque de référence) : {_verdict_text(ref)}")
    if ref is not None and own != ref:
        c.error("Les deux vérifications divergent : à signaler.")
    else:
        c.ok("Les deux vérifications concordent.")
    if not c.confirm("Simuler des altérations sur une COPIE de la transaction ?", default=True):
        return
    base = tx.to_export_dict()
    sig = bytearray(bytes.fromhex(tx.signature))
    sig[0] ^= 1
    variants = [("montant modifié (+1)", {"amount": tx.amount + 1}),
                ("nonce modifié (+1)", {"nonce": tx.nonce + 1}),
                ("destinataire modifié", {"recipient_address": "0" * 64}),
                ("signature modifiée (1 bit)", {"signature": bytes(sig).hex()})]
    rows = []
    for label, change in variants:
        data = dict(base, **change)
        data.pop("tx_id", None)
        try:
            copy = Transaction(data["sender_public_key"], data["recipient_address"], data["amount"], data["nonce"],
                               data["timestamp"], data["signature_type"], data["signature"], data.get("chain_id"))
            res = "REJETÉE" if not copy.verify_signature() else "ACCEPTÉE (anormal)"
        except BlockchainError:
            res = "REJETÉE"
        rows.append([label, res])
    c.table(["Altération", "Résultat"], rows)
    c.say("L'original n'est pas modifié : " + ("signature toujours valide." if tx.verify_signature() else "invalide."))
    c.pause()


def mode_history(app):
    """Historique des transactions de la session et statut (fiches verticales : TX_ID et signature complets)."""
    c, s = app.console, app.session
    c.title("HISTORIQUE DES TRANSACTIONS")
    entries = []
    confirmed = set()
    if s.chain is not None:
        for b in s.chain.chain:
            for t in b.transactions:
                confirmed.add(t.tx_id)
                entries.append((t, f"confirmée (bloc {b.index})"))
        pending = {t.tx_id for t in s.chain.mempool}
    else:
        pending = set()
    for rec in app.tx_history:
        t = rec["tx"]
        if t.tx_id in confirmed:
            continue
        if t.tx_id in pending:
            status = "en attente"
        elif rec["submitted"] is False:
            status = "refusée"
        elif rec["submitted"] is None:
            status = "non soumise"
        else:
            status = "retirée de la mempool"
        entries.append((t, status))
    if not entries:
        c.say("Aucune transaction pour le moment.")
    else:
        chain_modes.show_tx_cards(app, entries)
    c.pause()


TRANSACTION_ENTRIES = [("Créer, signer et soumettre une transaction", mode_create_tx),
                       ("Vérifier une transaction", mode_verify_tx),
                       ("Consulter la mempool (transactions en attente)", mode_mempool),
                       ("Consulter l'historique des transactions", mode_history),
                       ("Soumettre à nouveau la dernière transaction (test de rejeu)", mode_replay)]
