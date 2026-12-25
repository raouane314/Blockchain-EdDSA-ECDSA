"""
Bloc de la chaîne et bloc Genesis.

Un bloc contient des transactions, mais son hash ne porte que sur l'EN-TÊTE :

    hash = SHA-256( étiquette ‖ JSON canonique de
                    {index, timestamp, previous_hash, merkle_root, nonce, difficulty, allocations_hash} )

Les transactions sont « résumées » par la racine de Merkle : modifier une transaction change la racine,
donc le hash du bloc, donc le ``previous_hash`` du bloc suivant, et ainsi de suite jusqu'au bout de la
chaîne : c'est ce chaînage qui rend la modification d'un ancien bloc détectable.

Le bloc Genesis (index 0) est particulier : pas de bloc précédent (previous_hash = 64 zéros), pas de
transaction, difficulté 0 (aucun minage), et il porte les ALLOCATIONS INITIALES (adresse -> solde),
engagées dans le hash via ``allocations_hash``. Les blocs suivants ont des allocations vides.
"""

from .errors import InvalidBlockError, InvalidTransactionError
from .merkle_tree import merkle_root as compute_merkle_root_from_ids
from .proof_of_work import MAX_DIFFICULTY, meets_difficulty
from .transaction import Transaction
from .utils import (DOMAIN_ALLOCATIONS, DOMAIN_BLOCK, MAX_AMOUNT, ZERO_HASH, canonical_json,
                    current_timestamp, is_lower_hex, is_strict_int, sha256_hex)

_BLOCK_FIELDS = {"index", "timestamp", "transactions", "previous_hash", "merkle_root",
                 "nonce", "difficulty", "hash", "allocations"}


def validate_allocations(allocations):
    """Vérifie un dictionnaire {adresse: solde initial}. Lève InvalidBlockError sinon."""
    if not isinstance(allocations, dict):
        raise InvalidBlockError("Les allocations doivent être un dictionnaire {adresse: montant}")
    for address, amount in allocations.items():
        if not is_lower_hex(address, 32):
            raise InvalidBlockError(f"Allocation : adresse invalide {address!r}")
        if not is_strict_int(amount) or not 1 <= amount <= MAX_AMOUNT:
            raise InvalidBlockError(f"Allocation : montant invalide pour {address[:8]}…")


def allocations_hash(allocations):
    """Empreinte des allocations (engagement inclus dans l'en-tête du bloc)."""
    return sha256_hex(DOMAIN_ALLOCATIONS + canonical_json(allocations))


class Block:
    """Bloc : index, timestamp, transactions, previous_hash, merkle_root, nonce, difficulty, hash."""

    def __init__(self, index, timestamp, transactions, previous_hash, difficulty,
                 nonce=0, merkle_root=None, hash=None, allocations=None):  # noqa: A002 (nom imposé par l'énoncé)
        self.index = index
        self.timestamp = timestamp
        self.transactions = list(transactions)
        self.previous_hash = previous_hash
        self.difficulty = difficulty
        self.nonce = nonce                         # nonce de MINAGE (≠ nonce des transactions)
        self.allocations = dict(allocations) if allocations else {}
        # Si merkle_root / hash sont fournis (chargement, tests), on les garde tels quels : la
        # validation les recalculera pour détecter toute incohérence.
        self.merkle_root = merkle_root if merkle_root is not None else self.compute_merkle_root()
        self.hash = hash if hash is not None else self.compute_hash()

    # --- Calculs -------------------------------------------------------------------------

    def tx_ids(self):
        """Identifiants des transactions, dans l'ordre du bloc."""
        return [tx.tx_id for tx in self.transactions]

    def compute_merkle_root(self):
        """Racine de Merkle recalculée à partir des transactions du bloc."""
        return compute_merkle_root_from_ids(self.tx_ids())

    def header_fields(self):
        """Champs de l'en-tête : exactement ce qui est haché (pas la liste des transactions)."""
        return {"index": self.index, "timestamp": self.timestamp,
                "previous_hash": self.previous_hash, "merkle_root": self.merkle_root,
                "nonce": self.nonce, "difficulty": self.difficulty,
                "allocations_hash": allocations_hash(self.allocations)}

    def compute_hash(self):
        """SHA-256 de l'en-tête (le champ ``hash`` lui-même n'y figure pas)."""
        return sha256_hex(DOMAIN_BLOCK + canonical_json(self.header_fields()))

    # --- Contrôles d'intégrité (chacun lève InvalidBlockError) ---------------------------------

    def check_structure(self):
        """Types et formats de tous les champs du bloc."""
        if not is_strict_int(self.index) or self.index < 0:
            raise InvalidBlockError("Index invalide")
        if not is_strict_int(self.timestamp) or self.timestamp < 0:
            raise InvalidBlockError("Horodatage du bloc invalide")
        if not is_strict_int(self.nonce) or self.nonce < 0:
            raise InvalidBlockError("Nonce de minage invalide")
        if not is_strict_int(self.difficulty) or not 0 <= self.difficulty <= MAX_DIFFICULTY:
            raise InvalidBlockError("Difficulté invalide")
        for name in ("previous_hash", "merkle_root", "hash"):
            if not is_lower_hex(getattr(self, name), 32):
                raise InvalidBlockError(f"Champ {name} invalide : 64 caractères hexa minuscules attendus")
        if not isinstance(self.transactions, list) or \
                not all(isinstance(tx, Transaction) for tx in self.transactions):
            raise InvalidBlockError("Les transactions doivent former une liste de Transaction")
        validate_allocations(self.allocations)

    def check_hash(self):
        """Le hash enregistré doit être égal au hash recalculé."""
        if self.compute_hash() != self.hash:
            raise InvalidBlockError(f"Bloc {self.index} : hash enregistré différent du hash recalculé")

    def check_proof_of_work(self):
        """Le hash doit satisfaire la difficulté annoncée par le bloc."""
        if not meets_difficulty(self.hash, self.difficulty):
            raise InvalidBlockError(
                f"Bloc {self.index} : preuve de travail invalide (difficulté {self.difficulty})")

    def check_merkle_root(self):
        """La racine de Merkle enregistrée doit correspondre aux transactions du bloc."""
        try:
            recomputed = self.compute_merkle_root()
        except InvalidTransactionError as exc:
            raise InvalidBlockError(f"Bloc {self.index} : transaction mal formée ({exc})") from exc
        if recomputed != self.merkle_root:
            raise InvalidBlockError(f"Bloc {self.index} : racine de Merkle incohérente avec les transactions")

    def check_transactions(self, verify_signatures=True):
        """Format, signature et absence de doublon pour chaque transaction (sans l'état des comptes)."""
        seen = set()
        for position, tx in enumerate(self.transactions):
            try:
                tx.validate_format()
                if verify_signatures and not tx.verify_signature():
                    raise InvalidTransactionError("signature invalide")
                tx_id = tx.tx_id
            except InvalidTransactionError as exc:
                raise InvalidBlockError(f"Bloc {self.index}, transaction {position} : {exc}") from exc
            if tx_id in seen:
                raise InvalidBlockError(f"Bloc {self.index} : transaction dupliquée ({tx_id[:10]}…)")
            seen.add(tx_id)

    def check_integrity(self, verify_signatures=True):
        """Enchaîne tous les contrôles propres au bloc (hors liaison avec le bloc précédent et soldes)."""
        self.check_structure()
        self.check_hash()
        self.check_proof_of_work()
        self.check_merkle_root()
        self.check_transactions(verify_signatures)

    def verify_integrity(self, verify_signatures=True):
        """Version booléenne de ``check_integrity``."""
        try:
            self.check_integrity(verify_signatures)
            return True
        except InvalidBlockError:
            return False

    # --- Création du Genesis ---------------------------------------------------------------------

    @classmethod
    def genesis(cls, allocations, timestamp=None):
        """
        Bloc Genesis : index 0, aucun bloc précédent, aucune transaction, difficulté 0 (donc aucun
        minage). Les soldes de départ des comptes sont les ``allocations`` {adresse: montant}.
        """
        validate_allocations(allocations)
        ts = current_timestamp() if timestamp is None else timestamp
        return cls(0, ts, [], ZERO_HASH, 0, allocations=allocations)

    # --- Sérialisation ---------------------------------------------------------------------------

    def to_dict(self):
        """Représentation complète du bloc (aucune clé privée : un bloc n'en contient jamais)."""
        return {"index": self.index, "timestamp": self.timestamp,
                "transactions": [tx.to_export_dict() for tx in self.transactions],
                "previous_hash": self.previous_hash, "merkle_root": self.merkle_root,
                "nonce": self.nonce, "difficulty": self.difficulty, "hash": self.hash,
                "allocations": dict(self.allocations)}

    @classmethod
    def from_dict(cls, data):
        """Reconstruit un bloc SANS recalculer hash ni racine (la validation s'en chargera)."""
        if not isinstance(data, dict) or set(data) != _BLOCK_FIELDS:
            raise InvalidBlockError("Bloc mal formé : champs inattendus ou manquants")
        if not isinstance(data["transactions"], list):
            raise InvalidBlockError("Bloc mal formé : transactions")
        if not (isinstance(data["merkle_root"], str) and isinstance(data["hash"], str)):
            raise InvalidBlockError("Bloc mal formé : merkle_root et hash doivent être présents")
        transactions = [Transaction.from_export_dict(t) if isinstance(t, dict) and "sender_public_key" in t
                        else Transaction.from_dict(t)             # ancien format (v1) toujours lisible
                        for t in data["transactions"]]
        return cls(data["index"], data["timestamp"], transactions, data["previous_hash"],
                   data["difficulty"], data["nonce"], data["merkle_root"], data["hash"],
                   data["allocations"])

    def __repr__(self):
        return (f"Block(index={self.index}, tx={len(self.transactions)}, "
                f"hash={self.hash[:10]}…, nonce={self.nonce})")
