"""
Portefeuille : détient une paire de clés (ECDSA ou EdDSA) et signe des transactions.

La clé privée reste en mémoire dans l'objet Wallet : elle n'est JAMAIS copiée dans une transaction,
un bloc ou un fichier de la blockchain, et n'apparaît pas dans ``repr()``.
"""

from .signatures import address_from_public_key, get_scheme
from .transaction import Transaction


class Wallet:
    """Compte d'un utilisateur : clés + création de transactions signées."""

    def __init__(self, signature_type="ECDSA", private_key=None):
        self.signature_type = signature_type
        self._scheme = get_scheme(signature_type)
        # clé privée : entier d (ECDSA) ou graine de 32 octets (EdDSA)
        self._private_key = (self._scheme.generate_private_key()
                             if private_key is None else private_key)
        self.public_key_hex = self._scheme.public_key_hex(self._private_key)   # valide aussi la clé
        self.address = address_from_public_key(signature_type, self.public_key_hex)

    def create_transaction(self, recipient, amount, nonce, timestamp=None, chain_id=None):
        """
        Crée ET signe une transaction de ce compte vers l'adresse ``recipient``. Si ``chain_id`` est donné
        (hash du Genesis de la chaîne visée), il est inclus dans le message signé : anti-rejeu inter-chaînes.
        """
        tx = Transaction(self.public_key_hex, recipient, amount, nonce, timestamp,
                         self.signature_type, chain_id=chain_id)
        return tx.sign(self._private_key)

    def reveal_private_key_hex(self):
        """
        Clé privée en hexadécimal (64 caractères : d pour ECDSA, graine pour EdDSA). SEUL accès explicite au
        secret : à n'appeler que depuis la consultation confirmée des secrets (option 27 de main.py).
        """
        key = self._private_key
        return format(key, "064x") if isinstance(key, int) else key.hex()

    def __repr__(self):
        return f"Wallet({self.signature_type}, adresse={self.address[:10]}…)"
