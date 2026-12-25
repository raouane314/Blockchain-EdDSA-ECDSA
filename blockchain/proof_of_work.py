"""
Proof of Work (preuve de travail) — VERSION PÉDAGOGIQUE SIMPLIFIÉE.

Idée : trouver un nonce tel que le hash du bloc commence par ``difficulty`` zéros hexadécimaux.
Chaque zéro supplémentaire multiplie le travail moyen par 16 (un chiffre hexa a 16 valeurs).
Il n'existe pas de raccourci : on essaie les nonces 0, 1, 2, ... jusqu'à réussir. En revanche,
VÉRIFIER une preuve ne coûte qu'UN hash.

Simplifications par rapport à une vraie blockchain (ex. Bitcoin) :
  - difficulté exprimée en chiffres hexadécimaux nuls, pas par une cible numérique de 256 bits ;
  - difficulté FIXE pour toute la chaîne : pas de réajustement selon le temps de minage ;
  - un seul mineur local : pas de réseau, pas de concurrence, pas de règle de la chaîne la plus longue ;
  - pas de récompense de minage ni de frais de transaction.

Ce module est indépendant de la classe Block : il utilise seulement ses attributs ``difficulty``,
``nonce``, ``hash`` et sa méthode ``compute_hash()``.
"""

import time
from dataclasses import dataclass

from .errors import MiningError
from .utils import is_lower_hex, is_strict_int

MAX_DIFFICULTY = 64        # un hash SHA-256 hexadécimal a 64 chiffres


def validate_difficulty(difficulty):
    """Lève MiningError si la difficulté n'est pas un entier entre 0 et 64."""
    if not is_strict_int(difficulty) or not 0 <= difficulty <= MAX_DIFFICULTY:
        raise MiningError(f"Difficulté invalide : entier entre 0 et {MAX_DIFFICULTY} attendu")


def meets_difficulty(hash_hex, difficulty):
    """Vrai si ``hash_hex`` (64 caractères hexa) commence par ``difficulty`` zéros."""
    validate_difficulty(difficulty)
    return is_lower_hex(hash_hex, 32) and hash_hex.startswith("0" * difficulty)


@dataclass
class MiningResult:
    """Résultat d'un minage : nonce trouvé, hash obtenu, nombre de tentatives et durée."""

    nonce: int
    hash: str
    attempts: int
    elapsed: float            # secondes

    @property
    def hash_rate(self):
        """Hashs par seconde (0 si la durée mesurée est nulle)."""
        return self.attempts / self.elapsed if self.elapsed > 0 else 0.0


def mine(block, max_attempts=None):
    """
    Cherche un nonce valide pour ``block`` (difficulté = ``block.difficulty``).

    Modifie ``block.nonce`` et ``block.hash`` et retourne un MiningResult. Lève MiningError si
    ``max_attempts`` est atteint (garde-fou contre une difficulté trop élevée pour la machine).
    """
    validate_difficulty(block.difficulty)
    if max_attempts is not None and (not is_strict_int(max_attempts) or max_attempts < 1):
        raise MiningError("max_attempts doit être un entier >= 1 (ou None)")
    start = time.perf_counter()
    nonce = 0
    while True:
        block.nonce = nonce
        candidate = block.compute_hash()
        if meets_difficulty(candidate, block.difficulty):
            block.hash = candidate
            return MiningResult(nonce, candidate, nonce + 1, time.perf_counter() - start)
        nonce += 1
        if max_attempts is not None and nonce >= max_attempts:
            raise MiningError(f"Aucun nonce valide trouvé en {max_attempts} tentatives")


def verify_proof_of_work(block):
    """
    Vérifie la preuve de travail SANS faire confiance au hash enregistré : on le recalcule à partir
    du bloc, on le compare à ``block.hash`` puis on contrôle la difficulté.
    """
    try:
        recomputed = block.compute_hash()
        return recomputed == block.hash and meets_difficulty(recomputed, block.difficulty)
    except (MiningError, ValueError, TypeError):
        return False
