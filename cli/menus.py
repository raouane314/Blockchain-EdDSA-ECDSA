"""
Menu principal unique de ``python main.py`` : 5 parties, chacune avec son sous-menu (numérotation locale 1, 2, 3...).

Le menu est piloté par des données : ``MENU_SECTIONS`` associe chaque numéro à une fonction réelle (aucune option
factice). Les secrets (clés privées, graines, nonces) sont masqués partout ; le menu Paramètres les révèle TEMPORAIREMENT.
"""

from . import chain_modes, crypto_modes, curve_modes, info, performance, security_demos, tx_modes, workspace_modes
from .auto_demo import run_demo
from .console import Console, QuitRequested
from .secrets import consult_secrets
from .session import Session, Workspace

BANNER = "=" * 56
TITLE = "BLOCKCHAIN ECDSA / EdDSA — PROJET ARMO — M1 SSI"


def _auto(app):
    app.console.title("DÉMONSTRATION AUTOMATIQUE")
    run_demo(app.difficulty, out=app.console.say)
    app.console.pause()


def _security(index):
    def run(app):
        app.console.title(f"D{17 + index} — {security_demos.SECURITY_DEMOS[index][0].upper()}")
        result = security_demos.SECURITY_DEMOS[index][1](app.console.say)
        if isinstance(result, dict):
            app.demo_secrets.update(result.get("secrets", {}))
        app.console.say("\n(Les secrets éventuellement retrouvés ne sont pas affichés : menu Paramètres, « Afficher temporairement les clés privées ».)")
        app.console.pause()
    return run


def _perf(func_name):
    def run(app):
        getattr(performance, func_name)(app.console)
        app.console.pause()
    return run


MENU_SECTIONS = [
    ("A — COUCHE CRYPTOGRAPHIQUE", [
        (1, "Arithmétique modulaire", crypto_modes.mode_modular),
        (30, "Opérations sur les courbes elliptiques", curve_modes.mode_curves),
        (2, "Générer une paire de clés ECDSA", crypto_modes.ecdsa_generate),
        (3, "Signer un message avec ECDSA", crypto_modes.ecdsa_sign_menu),
        (4, "Vérifier une signature ECDSA", crypto_modes.ecdsa_verify_menu),
        (5, "Générer une paire de clés Ed25519", crypto_modes.eddsa_generate),
        (6, "Signer un message avec Ed25519", crypto_modes.eddsa_sign_menu),
        (36, "Vérifier une signature Ed25519", crypto_modes.eddsa_verify_menu),
        (37, "Comparer scratch / bibliothèque : conformité et tailles", crypto_modes.mode_compare),
        (38, "Benchmarks : temps d'exécution", _perf("run_quick"))]),
    ("B — GESTION ET EXPÉRIMENTATION DE LA BLOCKCHAIN", [
        (10, "Démonstration automatique", _auto),
        (11, "Créer une nouvelle blockchain", chain_modes.mode_create),
        (32, "Consulter les blockchains existantes", workspace_modes.mode_list),
        (33, "Sélectionner une blockchain", workspace_modes.mode_select),
        (34, "Gérer une blockchain", None),                      # sous-menu : défini plus bas (mode_manage_active)
        (35, "Supprimer une blockchain", workspace_modes.mode_delete),
        (12, "Consulter les comptes et les soldes", chain_modes.mode_accounts),
        (7, "Créer, signer et soumettre une transaction", tx_modes.mode_create_tx),
        (8, "Vérifier une transaction", tx_modes.mode_verify_tx),
        (13, "Consulter la mempool (transactions en attente)", tx_modes.mode_mempool),
        (9, "Consulter l'historique des transactions", tx_modes.mode_history),
        (31, "Soumettre à nouveau la dernière transaction (test de rejeu)", tx_modes.mode_replay),
        (14, "Miner un bloc", chain_modes.mode_mine),
        (15, "Vérifier l'intégrité de la blockchain", chain_modes.mode_verify),
        (16, "Exporter la blockchain au format JSON", chain_modes.mode_export)]),
    ("C — DÉMONSTRATIONS DE SÉCURITÉ", [
        (17, "Réutilisation du nonce ECDSA", _security(0)),
        (18, "Biais du nonce ECDSA", _security(1)),
        (19, "Malléabilité des signatures et Low-S", _security(2)),
        (20, "Attaque par rejeu", _security(3)),
        (21, "Sécurité du nonce EdDSA", _security(4))]),
    ("D — ÉVALUATION DES PERFORMANCES", [
        (22, "Mesures rapides", _perf("run_quick")),
        (23, "Mesures complètes", _perf("run_full")),
        (24, "Comparaison des performances", _perf("run_primitives")),
        (25, "Tailles des clés et signatures", _perf("run_sizes")),
        (26, "Débit de validation de la blockchain", _perf("run_throughput"))]),
    ("E — PARAMÈTRES ET INFORMATIONS", [
        (27, "Afficher temporairement les clés privées", consult_secrets),
        (28, "Informations sur le projet", info.mode_project_info),
        (29, "Informations sur l'environnement et les bibliothèques", info.mode_environment_info)]),
]
ACTIONS = {n: f for _, entries in MENU_SECTIONS for n, _, f in entries}
SHORT_TITLES = ["COUCHE CRYPTOGRAPHIQUE", "GESTION ET EXPÉRIMENTATION DE LA BLOCKCHAIN", "DÉMONSTRATIONS DE SÉCURITÉ",
                "ÉVALUATION DES PERFORMANCES", "PARAMÈTRES ET INFORMATIONS"]
# Sous-menu « Algorithmes cryptographiques » : ancienne organisation à numéros 2 à 9 (numéros plats du registre)
ALGORITHM_LAYOUT = [("ECDSA / secp256k1", [2, 3, 4]), ("Ed25519 (EdDSA, RFC 8032)", [5, 6, 36]), ("ANALYSE", [37, 38])]
ALGORITHM_NUMBERS = tuple(n for _, numbers in ALGORITHM_LAYOUT for n in numbers)
ALGORITHM_CHOICES = {local: n for local, n in enumerate(ALGORITHM_NUMBERS, 2)}      # numéro affiché 2..9 -> numéro plat
ALGORITHMS = [(label, f) for n in ALGORITHM_NUMBERS for _, label, f in [next(e for e in MENU_SECTIONS[0][1] if e[0] == n)]]


def _submenu(title, entries, back_label, guard=None, subtitle=None):
    """
    Fabrique un sous-menu (numérotation locale 1..n, 0 = retour) à partir de fonctions existantes. ``title`` peut être
    une fonction de l'application (titre dynamique) ; ``guard(app)`` faux = accès refusé (le garde explique pourquoi).
    """
    def run(app):
        if guard is not None and not guard(app):
            return
        while True:
            shown = title(app) if callable(title) else title
            app._print(shown, [(i, label) for i, (label, _) in enumerate(entries, 1)], back_label,
                       subtitle(app) if subtitle else None)
            choice = app._ask_menu_choice("sub", len(entries))
            if choice == 0:
                return
            app.run_action(entries[choice - 1][1])
    return run


def algorithms_menu_text():
    lines = ["", BANNER, "          ALGORITHMES CRYPTOGRAPHIQUES", BANNER, ""]
    local = 2
    for header, numbers in ALGORITHM_LAYOUT:
        lines += [header, ""]
        for n in numbers:
            label = next(e[1] for e in MENU_SECTIONS[0][1] if e[0] == n)
            lines.append(f"  {local}. {label}")
            local += 1
        lines.append("")
    lines += ["0. Retour", BANNER]
    return "\n".join(lines)


def mode_algorithms(app):
    """Ancien sous-menu : choix 2 à 9 (clés, signatures, analyse) ; chaque entrée appelle la fonction existante."""
    while True:
        app.console.say(algorithms_menu_text())
        choice = app._ask_menu_choice("sub", 9)
        if choice == 0:
            return
        if choice == 1:
            app.console.error("Choix invalide : entrez 0 ou un numéro de 2 à 9.")
            continue
        app.run_action(ACTIONS[ALGORITHM_CHOICES[choice]])


# « Gestion des transactions » : fusion des anciens sous-menus « Transactions signées » et « Effectuer des transactions »
mode_manage_transactions = _submenu("GESTION DES TRANSACTIONS", tx_modes.TRANSACTION_ENTRIES,
                                    "Retour au menu Gestion et expérimentation de la blockchain")

# « Gérer la blockchain active » : opérations sur UNE blockchain (la blockchain active), sans doublon avec le menu parent
ACTIVE_ENTRIES = [("Consulter les comptes et les soldes", chain_modes.mode_accounts),
                  ("Gestion des transactions", mode_manage_transactions),
                  ("Miner un bloc", chain_modes.mode_mine),
                  ("Vérifier l'intégrité de la blockchain", chain_modes.mode_verify),
                  ("Exporter la blockchain au format JSON", chain_modes.mode_export)]
mode_manage_active = _submenu("GESTION DE LA BLOCKCHAIN", ACTIVE_ENTRIES, "Retour",
                              guard=workspace_modes.require_active,
                              subtitle=lambda app: f"BLOCKCHAIN ACTIVE : {app.workspace.active.name}")

# PARTS : [(titre de la partie, [(libellé, fonction), ...])] ; la numérotation affichée est LOCALE à chaque sous-menu.
# Couche cryptographique : 3 modules (le 3e ouvre un sous-menu de 5 entrées). Gestion de la blockchain : 6 entrées dont
# « Gérer la blockchain active » (sous-menu de 5 entrées dont « Gestion des transactions »). Les numéros plats de
# MENU_SECTIONS sont un registre de fonctions réelles.
_CRYPTO_ENTRIES = {n: (label, f) for n, label, f in MENU_SECTIONS[0][1]}
_CHAIN_ENTRIES = {n: (label, f) for n, label, f in MENU_SECTIONS[1][1]}
PARTS = [(SHORT_TITLES[0], [_CRYPTO_ENTRIES[1], _CRYPTO_ENTRIES[30],
                            ("Algorithmes cryptographiques", mode_algorithms)]),
         (SHORT_TITLES[1], [_CHAIN_ENTRIES[10], _CHAIN_ENTRIES[11], _CHAIN_ENTRIES[32], _CHAIN_ENTRIES[33],
                            ("Gérer une blockchain", mode_manage_active), _CHAIN_ENTRIES[35]])]
PARTS += [(short, [(label, f) for _, label, f in entries])
          for short, (_, entries) in zip(SHORT_TITLES[2:], MENU_SECTIONS[2:])]
ACTIONS[34] = mode_manage_active


class App:
    """Application : console, session (comptes + chaîne), état A/B, historique, secrets de démonstration."""

    def __init__(self, console=None, difficulty=3):
        self.console = console or Console()
        self.workspace = Workspace()               # toutes les blockchains (états indépendants) + blockchain active
        self._no_chain = Session()                 # session vide renvoyée s'il n'y a pas de blockchain active (jamais enregistrée)
        self.difficulty = difficulty
        self.ab = {"ec_keys": None, "ec_sig": None, "ec_msg": None,
                   "ed_keys": None, "ed_sig": None, "ed_msg": None}
        self.level = None                          # "main" / "part" pendant la saisie d'un choix de menu, sinon None
        self.demo_secrets = {}                     # label -> hex ; jamais affichés hors consultation explicite

    # --- blockchain ACTIVE : chaque accès relit ``workspace`` (aucune copie, aucune référence mémorisée) -------------------

    @property
    def session(self):
        return self.workspace.active or self._no_chain

    @session.setter
    def session(self, session):
        """Compatibilité : enregistre (si besoin) et active la session donnée ; une session sans chaîne désélectionne."""
        if session.chain is None:
            self.workspace.active_id = None
            self._no_chain = session
            return
        ident = self.workspace.identifier_of(session)
        if ident is None:
            ident = self.workspace.add(session)
        self.workspace.select(ident)

    @property
    def tx_history(self):
        return self.session.tx_history

    @property
    def last_tx(self):
        return self.session.last_tx

    @last_tx.setter
    def last_tx(self, tx):
        self.session.last_tx = tx

    def record_tx(self, tx, submitted=None, error=None):
        self.session.record_tx(tx, submitted, error)

    def _print(self, title, rows, zero_label, subtitle=None):
        lines = ["", BANNER, f" {title}", BANNER, ""]
        if subtitle:
            lines += [subtitle, ""]
        lines += [f"  {n}. {label}" for n, label in rows]
        lines += ["", f"  0. {zero_label}", BANNER]
        self.console.say("\n".join(lines))

    def print_menu(self):
        """Menu principal : les 5 parties seulement."""
        self._print(TITLE, [(i, title) for i, (title, _) in enumerate(PARTS, 1)], "Quitter")

    def print_submenu(self, index):
        title, entries = PARTS[index - 1]
        self._print(title, [(i, label) for i, (label, _) in enumerate(entries, 1)], "Retour au menu principal")

    def _ask_menu_choice(self, level, maximum):
        """``self.level`` ("main"/"part") n'est défini QUE pendant la saisie d'un choix de menu (utile aux tests)."""
        self.level = level
        try:
            return self.console.ask_int("Votre choix", 0, maximum)
        finally:
            self.level = None

    def run_action(self, action):
        """Exécute une option ; le menu ne se ferme jamais sur une erreur ou un Ctrl+C."""
        c = self.console
        try:
            action(self)
        except QuitRequested:
            raise
        except KeyboardInterrupt:
            c.error("Opération interrompue : retour au menu.")
        except Exception as exc:                       # filet de sécurité
            c.error(f"Erreur inattendue ({type(exc).__name__}) : {exc}")

    def run_part(self, index):
        """Sous-menu d'une partie : numérotation locale, 0 = retour au menu principal."""
        entries = PARTS[index - 1][1]
        while True:
            self.print_submenu(index)
            choice = self._ask_menu_choice("part", len(entries))
            if choice == 0:
                return
            self.run_action(entries[choice - 1][1])

    def run(self):
        """Boucle du menu principal (retourne 0). Ne se ferme que sur 0 ou fin d'entrée."""
        c = self.console
        try:
            while True:
                self.print_menu()
                choice = self._ask_menu_choice("main", len(PARTS))
                if choice == 0:
                    break
                self.run_part(choice)
        except QuitRequested:
            c.say("")
        c.say("Au revoir.")
        return 0
