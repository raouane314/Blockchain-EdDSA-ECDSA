"""
Gestion des blockchains indépendantes : consulter, sélectionner, supprimer (``app.workspace``).

Ce module ne manipule que la LISTE des blockchains ; les opérations sur une blockchain (comptes, transactions, minage,
vérification, export) sont dans ``chain_modes`` / ``tx_modes`` et s'appliquent toujours à la blockchain ACTIVE.
"""

from .chain_modes import explain_no_active


def _rows(app):
    ws = app.workspace
    rows = []
    for number, (ident, s) in enumerate(ws.items(), 1):
        rows.append([number, s.name + (" *" if ident == ws.active_id else ""), len(s.accounts), len(s.chain.chain),
                     len(s.chain.mempool), s.chain.difficulty])
    return rows


def _show_list(app):
    app.console.table(["N°", "Nom (* = active)", "Comptes", "Blocs", "En attente", "Difficulté"], _rows(app))


def mode_list(app):
    """Liste des blockchains enregistrées et de leurs principales informations."""
    c, ws = app.console, app.workspace
    c.title("BLOCKCHAINS EXISTANTES")
    if len(ws) == 0:
        c.say("Aucune blockchain n'existe encore (menu Gestion et expérimentation, « Créer une nouvelle blockchain »).")
    else:
        _show_list(app)
        active = ws.active
        c.say(f"\nBlockchain active : {active.name if active else 'aucune (sélectionnez-en une)'}")
    c.pause()


def _choose(app, prompt):
    """Numéro de blockchain demandé à l'utilisateur ; retourne (identifiant, session) ou None."""
    c, ws = app.console, app.workspace
    if len(ws) == 0:
        c.error("Aucune blockchain n'existe encore : créez-en une d'abord.")
        return None
    _show_list(app)
    choice = c.ask_int(f"\n{prompt} (0 = annuler)", 0, len(ws))
    return None if choice == 0 else ws.items()[choice - 1]


def mode_select(app):
    """Rend active la blockchain choisie ; aucune donnée n'est copiée, déplacée ou perdue."""
    c, ws = app.console, app.workspace
    c.title("SÉLECTIONNER UNE BLOCKCHAIN")
    picked = _choose(app, "Blockchain à activer")
    if picked is None:
        return
    ident, session = picked
    ws.select(ident)
    c.ok(f"Blockchain active : « {session.name} » ({len(session.accounts)} comptes, {len(session.chain.chain)} blocs).")
    c.pause()


def mode_delete(app):
    """Supprime UNE blockchain après confirmation explicite ; les autres restent intactes."""
    c, ws = app.console, app.workspace
    c.title("SUPPRIMER UNE BLOCKCHAIN")
    picked = _choose(app, "Blockchain à supprimer")
    if picked is None:
        return
    ident, session = picked
    extra = " C'est la blockchain ACTIVE : il n'y en aura plus d'active." if ident == ws.active_id else ""
    c.say(f"\nSuppression de « {session.name} » : ses comptes, clés, blocs, mempool et historique seront PERDUS.{extra}")
    if c.ask(f"Pour confirmer, retapez exactement le nom « {session.name} » (Entrée = annuler) : ") != session.name:
        c.say("Confirmation absente ou différente : rien n'a été supprimé.")
        return
    was_active = ws.remove(ident)
    c.ok(f"Blockchain « {session.name} » supprimée ; les autres blockchains sont inchangées ({len(ws)} restante(s)).")
    if was_active:
        c.say("Aucune blockchain active : utilisez « Sélectionner une blockchain » ou créez-en une.")
    c.pause()


def require_active(app):
    """Vrai s'il y a une blockchain active ; sinon refuse avec un message proposant de créer ou sélectionner."""
    if app.workspace.active is not None:
        return True
    explain_no_active(app)
    app.console.pause()
    return False
