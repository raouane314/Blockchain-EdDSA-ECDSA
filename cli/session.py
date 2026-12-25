"""
État de la session interactive : les comptes (nom + portefeuille) et la blockchain en cours.

Les clés privées restent dans les objets ``Wallet`` en mémoire : elles ne sont jamais copiées dans la
blockchain, jamais écrites dans un fichier, jamais affichées.
"""

import random
import re
from dataclasses import dataclass

from blockchain import Blockchain, BlockchainError, Wallet
from blockchain.signatures import ECDSA, EDDSA
from blockchain.utils import short
from crypto_layer import ecdsa

MAX_AUTO_ACCOUNTS = 10
AUTO_NAME_PREFIX = "Compte"    # noms NEUTRES des comptes générés automatiquement (« Compte 1 », « Compte 2 »...)
MAX_ACCOUNTS = 20
MAX_BLOCKCHAINS = 10           # nombre maximal de blockchains conservées en mémoire
MAX_NAME_LENGTH = 20
MAX_DIFFICULTY_CLI = 5         # au-delà, le minage en Python prend de plusieurs minutes
MAX_BALANCE_CLI = 10**9
_NAME_RE = re.compile(r"^[A-Za-z0-9_\- ]+$")


class KeyImportError(ValueError):
    """Clé privée importée invalide (format, longueur ou valeur)."""


@dataclass
class Account:
    """Un compte : nom lisible + portefeuille (clé privée en mémoire uniquement)."""
    name: str
    wallet: Wallet

    @property
    def address(self):
        return self.wallet.address

    @property
    def signature_type(self):
        return self.wallet.signature_type


def validate_name(raw, existing=()):
    """Nom de compte : 1 à 20 caractères (lettres, chiffres, espace, _ -), unique (insensible à la casse)."""
    name = " ".join(str(raw).split())
    if not name:
        raise ValueError("Le nom ne peut pas être vide.")
    if len(name) > MAX_NAME_LENGTH:
        raise ValueError(f"Nom trop long ({MAX_NAME_LENGTH} caractères au maximum).")
    if not _NAME_RE.match(name):
        raise ValueError("Caractères autorisés : lettres, chiffres, espace, _ et -.")
    if name.lower() in {e.lower() for e in existing}:
        raise ValueError(f"Le nom « {name} » est déjà utilisé.")
    return name


def parse_private_key(signature_type, text):
    """
    Convertit une clé privée saisie en hexadécimal (64 caractères = 32 octets ; préfixe 0x toléré) vers le
    format attendu par les modules existants : entier d pour ECDSA (1 <= d <= n-1), graine de 32 octets pour
    EdDSA. Lève KeyImportError sinon. Le texte saisi n'est jamais recopié dans le message d'erreur.
    """
    raw = str(text).strip()
    if raw[:2].lower() == "0x":
        raw = raw[2:]
    if len(raw) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        raise KeyImportError("Format invalide : 64 caractères hexadécimaux (32 octets) attendus.")
    data = bytes.fromhex(raw)
    if signature_type == ECDSA:
        d = int.from_bytes(data, "big")
        if not ecdsa.is_valid_private_key(d):
            raise KeyImportError("Clé ECDSA invalide : la valeur doit être comprise entre 1 et n-1 (secp256k1).")
        return d
    if signature_type == EDDSA:
        return data
    raise KeyImportError(f"Algorithme inconnu : {signature_type}")


def make_wallet(signature_type, private_key_text=None):
    """Portefeuille neuf (clé tirée du CSPRNG) ou issu d'une clé privée importée (validée)."""
    if private_key_text is None:
        return Wallet(signature_type)
    key = parse_private_key(signature_type, private_key_text)
    try:
        return Wallet(signature_type, key)
    except ValueError as exc:
        raise KeyImportError("Clé privée refusée par la couche cryptographique.") from exc


class Session:
    """
    UNE blockchain et TOUT son état propre : comptes (portefeuilles et clés), blocs, soldes, mempool (dans ``chain``),
    historique des transactions et dernière transaction. Aucun de ces objets n'est partagé avec une autre session :
    c'est ce qui rend les blockchains indépendantes (voir ``Workspace``).
    """

    def __init__(self, name=None):
        self.name = name                 # nom de la blockchain (attribué par le Workspace)
        self.accounts = []
        self.chain = None
        self.tx_history = []             # [{"tx", "submitted", "error"}] : historique PROPRE à cette blockchain
        self.last_tx = None              # dernière transaction construite (test de rejeu)

    def record_tx(self, tx, submitted=None, error=None):
        for rec in self.tx_history:
            if rec["tx"] is tx:
                if submitted is not None:
                    rec["submitted"], rec["error"] = submitted, error
                return
        self.tx_history.append({"tx": tx, "submitted": submitted, "error": error})

    def reset(self, accounts, balances, difficulty, enforce_chain_id=True):
        """
        Crée une nouvelle blockchain. ``balances`` : liste de soldes initiaux (un par compte, >= 0 ; au moins un
        solde > 0). Les allocations sont intégrées au bloc Genesis : c'est la seule création de monnaie.
        """
        if len(accounts) != len(balances) or len(accounts) < 2:
            raise BlockchainError("Il faut au moins 2 comptes et un solde initial par compte.")
        allocations = {a.address: b for a, b in zip(accounts, balances) if b > 0}
        if not allocations:
            raise BlockchainError("Au moins un compte doit recevoir des fonds (offre totale > 0).")
        # enforce_chain_id : les transactions de l'interface portent le chain_id (hash du Genesis) dans le message signé
        chain = Blockchain(allocations, difficulty=difficulty, enforce_chain_id=enforce_chain_id)
        self.accounts, self.chain = list(accounts), chain
        return chain

    # --- recherche ---------------------------------------------------------------------------------

    def by_name(self, name):
        for account in self.accounts:
            if account.name.lower() == name.lower():
                return account
        return None

    def by_address(self, address):
        return next((a for a in self.accounts if a.address == address), None)

    def label(self, address):
        """Nom du compte si connu, sinon adresse abrégée."""
        account = self.by_address(address)
        return account.name if account else short(address)

    def pending_count(self, address):
        """Nombre de transactions de ce compte déjà en attente dans la mempool."""
        return sum(1 for tx in self.chain.mempool if tx.sender_address == address)

    def next_nonce(self, address):
        """Prochain nonce utilisable : nonce confirmé + transactions déjà en attente du compte."""
        return self.chain.get_nonce(address) + self.pending_count(address)


class Workspace:
    """
    Ensemble de blockchains INDÉPENDANTES (une ``Session`` chacune) et blockchain active.

    Il n'y a plus de variable unique « la blockchain » : chaque opération passe par ``active``. Créer, sélectionner ou
    supprimer une blockchain ne touche jamais l'état des autres ; la suppression retire la seule référence détenue ici
    (si la blockchain supprimée était active, il n'y a plus de blockchain active : jamais de référence orpheline).
    """

    def __init__(self):
        self._sessions = {}              # identifiant -> Session (ordre de création)
        self._next_id = 1
        self.active_id = None

    def __len__(self):
        return len(self._sessions)

    def items(self):
        """[(identifiant, session)] dans l'ordre de création."""
        return list(self._sessions.items())

    def sessions(self):
        return list(self._sessions.values())

    @property
    def active(self):
        return self._sessions.get(self.active_id)

    def get(self, ident):
        return self._sessions.get(ident)

    def identifier_of(self, session):
        return next((i for i, s in self._sessions.items() if s is session), None)

    def names(self):
        return [s.name for s in self._sessions.values()]

    def default_name(self):
        """« Blockchain 1 », « Blockchain 2 »... : premier nom libre."""
        taken = {n.lower() for n in self.names()}
        n = 1
        while f"Blockchain {n}" .lower() in taken:
            n += 1
        return f"Blockchain {n}"

    def add(self, session, name=None):
        """Enregistre une blockchain (nom unique, vérifié) SANS changer la blockchain active. Retourne son identifiant."""
        if session.chain is None:
            raise BlockchainError("Impossible d'enregistrer une session sans blockchain.")
        if self.identifier_of(session) is not None:
            raise BlockchainError("Cette blockchain est déjà enregistrée.")
        session.name = validate_name(name if name else self.default_name(), self.names())
        ident, self._next_id = self._next_id, self._next_id + 1
        self._sessions[ident] = session
        return ident

    def select(self, ident):
        if ident not in self._sessions:
            raise BlockchainError("Blockchain inconnue.")
        self.active_id = ident
        return self._sessions[ident]

    def remove(self, ident):
        """Supprime UNE blockchain (les autres sont intactes). Retourne True si c'était la blockchain active."""
        if ident not in self._sessions:
            raise BlockchainError("Blockchain inconnue.")
        del self._sessions[ident]
        was_active = ident == self.active_id
        if was_active:
            self.active_id = None
        return was_active


def create_auto_session(count=4, difficulty=2, rng=None, low=50, high=200):
    """
    Configuration automatique : ``count`` comptes nommés « Compte 1 », « Compte 2 »... (noms neutres : les noms de la
    démonstration automatique ne sont jamais réutilisés ici), algorithmes alternés ECDSA / EdDSA, clés tirées du
    CSPRNG, soldes initiaux aléatoires dans [low, high] (donc toujours valides).
    """
    if not 2 <= count <= MAX_AUTO_ACCOUNTS:
        raise ValueError(f"Nombre de comptes : entre 2 et {MAX_AUTO_ACCOUNTS}")
    rng = rng or random.SystemRandom()
    accounts = [Account(f"{AUTO_NAME_PREFIX} {i + 1}", Wallet(ECDSA if i % 2 == 0 else EDDSA)) for i in range(count)]
    balances = [rng.randint(low, high) for _ in accounts]
    session = Session()
    session.reset(accounts, balances, difficulty)
    return session
