"""
Gestion CENTRALISÉE de la visibilité des secrets (clés privées, graines Ed25519, nonces secrets).

Règle : les secrets sont MASQUÉS PARTOUT, en permanence. Il n'existe AUCUN état « secrets visibles » dans
l'application (pas de DEBUG, pas de variable d'environnement, pas d'interrupteur). La seule façon de voir un
secret est la CONSULTATION EXPLICITE de l'option 27 :

    1. avertissement ;  2. confirmation explicite (taper AFFICHER) ;  3. consultation ;
    4. à la sortie de la consultation, retour au menu : il n'y a rien à « réactiver », les secrets n'ont jamais
       cessé d'être masqués ailleurs.

Les secrets ne sont pas copiés ici : chaque ``SecretItem`` garde une fonction qui lit la valeur au moment
de la consultation seulement. Le texte d'un secret n'apparaît ni dans ``repr`` ni dans les messages d'erreur.

Rappel : outil PÉDAGOGIQUE. Ce n'est pas un coffre-fort : la mémoire du processus et l'historique du terminal
(ce qui a été affiché y reste) ne sont pas protégés.
"""

from dataclasses import dataclass, field
from typing import Callable

from crypto_layer import ecdsa, eddsa

CONFIRM_WORD = "AFFICHER"
MASK = "************  (masqué)"

WARNING = """ATTENTION : les clés privées, graines et nonces secrets vont être AFFICHÉS EN CLAIR.
 - Toute personne qui voit votre écran, ou qui lit l'historique du terminal, pourra les copier.
 - Avec une clé privée on peut signer à la place de son propriétaire.
 - Option réservée à la démonstration pédagogique, avec des clés de test ; jamais avec des clés réelles.
 - Les secrets sont masqués partout ailleurs ; à la fin de la consultation, rien ne reste « activé »."""


@dataclass(frozen=True)
class SecretItem:
    """Un secret consultable : groupe, libellé, et fonction qui lit la valeur (jamais mémorisée ici)."""
    group: str
    label: str
    provider: Callable[[], str] = field(repr=False, compare=False)

    def reveal(self):
        return self.provider()


def collect_secrets(app):
    """Liste les secrets actuellement en mémoire (valeurs NON lues : seulement des accès différés)."""
    items = []
    ec_keys, ec_sig, ec_msg = app.ab["ec_keys"], app.ab["ec_sig"], app.ab["ec_msg"]
    if ec_keys:
        d = ec_keys[0]
        items.append(SecretItem("Session cryptographique (menu Cryptographie)", "ECDSA : clé privée d",
                                lambda d=d: f"{d:064x}"))
        if ec_sig and ec_msg is not None:
            items.append(SecretItem("Session cryptographique (menu Cryptographie)",
                                    "ECDSA : nonce k de la dernière signature (RFC 6979)",
                                    lambda d=d, m=ec_msg: f"{ecdsa.rfc6979_nonce(d, m):064x}"))
    ed_keys, ed_sig, ed_msg = app.ab["ed_keys"], app.ab["ed_sig"], app.ab["ed_msg"]
    if ed_keys:
        seed = ed_keys[0]
        group = "Session cryptographique (menu Cryptographie)"
        items.append(SecretItem(group, "Ed25519 : graine secrète (32 octets)", lambda s=seed: s.hex()))
        items.append(SecretItem(group, "Ed25519 : scalaire secret a (après clamping)",
                                lambda s=seed: f"{eddsa.expand_secret(s)[0]:064x}"))
        items.append(SecretItem(group, "Ed25519 : préfixe de dérivation des nonces",
                                lambda s=seed: eddsa.expand_secret(s)[1].hex()))
        if ed_sig and ed_msg is not None:
            items.append(SecretItem(
                group, "Ed25519 : nonce r de la dernière signature",
                lambda s=seed, m=ed_msg: f"{eddsa._hash_to_scalar(eddsa.expand_secret(s)[1] + m.encode('utf-8')):064x}"))
    for blockchain in app.workspace.sessions():          # chaque blockchain a ses propres comptes et clés
        for account in blockchain.accounts:
            items.append(SecretItem(f"Blockchain « {blockchain.name} »",
                                    f"{account.name} ({account.signature_type}) : clé privée",
                                    account.wallet.reveal_private_key_hex))
    for label, value in app.demo_secrets.items():
        items.append(SecretItem("Démonstrations de sécurité (clés FICTIVES)", label, lambda v=value: v))
    return items


def consult_secrets(app):
    """Option 27 : consultation explicite, confirmée et ponctuelle. Ne laisse aucun état « visible »."""
    c = app.console
    c.title("AFFICHAGE TEMPORAIRE DES CLÉS PRIVÉES")
    c.say(WARNING)
    items = collect_secrets(app)
    if not items:
        c.say("\nAucun secret en mémoire pour le moment (générez des clés, créez une blockchain ou lancez une "
              "démonstration de sécurité). Rien à afficher.")
        return
    answer = c.ask(f"\nPour confirmer, tapez {CONFIRM_WORD} en majuscules (Entrée = annuler) : ")
    if answer != CONFIRM_WORD:
        c.say("Confirmation absente : annulé. Les secrets restent masqués.")
        return
    try:
        while True:
            c.section("Secrets disponibles")
            for i, item in enumerate(items, 1):
                c.say(f"  {i:2d}. [{item.group}] {item.label} : {MASK}")
            all_number = len(items) + 1
            c.say(f"  {all_number:2d}. Afficher tous les secrets ci-dessus\n   0. Terminer la consultation")
            choice = c.ask_int("Secret à afficher", 0, all_number)
            if choice == 0:
                break
            for item in (items if choice == all_number else [items[choice - 1]]):
                c.say(f"  >>> {item.label} : {item.reveal()}")
    finally:                                        # même sur Ctrl+C / fin de saisie
        c.say("Consultation terminée : tous les secrets sont de nouveau masqués.")
