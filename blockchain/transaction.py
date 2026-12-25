"""
Transaction signée (ECDSA ou EdDSA).

Champs :
    sender          clé publique de l'expéditeur (hexadécimal ; format propre à l'algorithme)
    recipient       adresse du destinataire (SHA-256 de « type:clé publique », 64 caractères hexa)
    amount          montant, entier strictement positif (plus petite unité, pas de décimales)
    nonce           numéro de séquence du COMPTE expéditeur (anti-rejeu) ; le premier vaut 0
    timestamp       date de création, en secondes Unix (entier)
    signature_type  « ECDSA » ou « EdDSA »
    signature       signature en hexadécimal (64 octets pour les deux algorithmes)
    chain_id        OPTIONNEL : identifiant de la chaîne visée (hash du Genesis, 64 caractères hexa). S'il est
                    présent, il est SIGNÉ : la transaction n'est valable que sur cette chaîne (anti-rejeu
                    inter-chaînes). Absent (None) : le message signé est exactement celui d'avant (compatibilité).

Deux sérialisations déterministes (octets identiques sur toutes les machines) :

 1. MESSAGE SIGNÉ  = étiquette de domaine ‖ JSON canonique de
    {version, sender, recipient, amount, nonce, timestamp, signature_type[, chain_id]}.
    - La signature n'est PAS dans le message qu'elle signe (impossible : elle n'existe pas encore).
    - signature_type EST signé : on ne peut pas remplacer l'algorithme sans casser la signature.
 2. TX_ID = SHA-256( étiquette ‖ JSON canonique de TOUS les champs, signature comprise ).
    L'identifiant désigne donc la transaction signée exacte.

Trois représentations existent : le JSON canonique ci-dessus (signature et TX_ID : INCHANGÉ), la forme
``to_dict`` (canonique, complète) et la forme d'EXPORT ``to_export_dict`` (noms explicites : sender_address,
sender_public_key, recipient_address, tx_id...), utilisée dans les fichiers JSON de la chaîne. Les
règles de signature et de calcul du TX_ID ne dépendent pas de la forme d'export.

Les champs sont validés strictement (types, longueurs, hexadécimal minuscule) car n'importe quel
participant du réseau peut fabriquer une transaction mal formée.
"""

from .errors import BlockchainError, InvalidTransactionError
from .signatures import address_from_public_key, get_scheme
from .utils import (DOMAIN_TX_ID, DOMAIN_TX_SIGN, MAX_AMOUNT, canonical_json,
                    current_timestamp, is_lower_hex, is_strict_int, sha256_hex)

TX_VERSION = 1

_FIELDS = ("sender", "recipient", "amount", "nonce", "timestamp", "signature_type", "signature")


class Transaction:
    """Transfert de ``amount`` unités de ``sender`` vers ``recipient``."""

    def __init__(self, sender, recipient, amount, nonce, timestamp=None,
                 signature_type="ECDSA", signature="", chain_id=None):
        self.sender = sender
        self.recipient = recipient
        self.amount = amount
        self.nonce = nonce
        self.timestamp = current_timestamp() if timestamp is None else timestamp
        self.signature_type = signature_type
        self.signature = signature
        self.chain_id = chain_id

    # --- Validation ------------------------------------------------------------------------

    def validate_fields(self):
        """
        Valide tous les champs SAUF la signature. Lève InvalidTransactionError au premier défaut.
        Les contrôles dépendent de ``signature_type`` : une clé ECDSA (33 octets) n'est pas
        acceptée sous le type EdDSA (32 octets), et inversement.
        """
        try:
            scheme = get_scheme(self.signature_type)
            scheme.check_public_key(self.sender)
        except BlockchainError as exc:
            raise InvalidTransactionError(f"Expéditeur ou type de signature invalide : {exc}") from exc
        if not is_lower_hex(self.recipient, 32):
            raise InvalidTransactionError("Destinataire invalide : adresse de 64 caractères hexa minuscules")
        if not is_strict_int(self.amount) or not 1 <= self.amount <= MAX_AMOUNT:
            raise InvalidTransactionError(f"Montant invalide : entier entre 1 et {MAX_AMOUNT} attendu")
        if not is_strict_int(self.nonce) or self.nonce < 0:
            raise InvalidTransactionError("Nonce invalide : entier positif ou nul attendu")
        if not is_strict_int(self.timestamp) or self.timestamp < 0:
            raise InvalidTransactionError("Horodatage invalide : entier positif ou nul attendu")
        if self.chain_id is not None and not is_lower_hex(self.chain_id, 32):
            raise InvalidTransactionError("Identifiant de chaîne invalide : 64 caractères hexa minuscules ou absent")

    def validate_format(self):
        """Valide tous les champs, signature comprise (longueur et encodage, pas l'authenticité)."""
        self.validate_fields()
        scheme = get_scheme(self.signature_type)
        if not is_lower_hex(self.signature, scheme.signature_size):
            raise InvalidTransactionError(
                f"Signature mal formée : {scheme.signature_size} octets en hexadécimal minuscule attendus")

    # --- Sérialisations déterministes -------------------------------------------------------

    def _signed_fields(self):
        fields = {"version": TX_VERSION, "sender": self.sender, "recipient": self.recipient,
                  "amount": self.amount, "nonce": self.nonce, "timestamp": self.timestamp,
                  "signature_type": self.signature_type}
        if self.chain_id is not None:            # champ optionnel : absent = message identique à l'ancien format
            fields["chain_id"] = self.chain_id
        return fields

    def signing_payload(self):
        """Octets exacts qui sont signés (la signature n'en fait pas partie)."""
        self.validate_fields()
        return DOMAIN_TX_SIGN + canonical_json(self._signed_fields())

    def to_dict(self):
        """Représentation complète (signature comprise), utilisée pour le TX_ID et la sauvegarde."""
        data = self._signed_fields()
        data["signature"] = self.signature
        return data

    @property
    def tx_id(self):
        """Identifiant de la transaction : SHA-256 de sa représentation complète (signature comprise)."""
        self.validate_format()
        return sha256_hex(DOMAIN_TX_ID + canonical_json(self.to_dict()))

    @property
    def sender_address(self):
        """Adresse (identifiant de compte) dérivée de la clé publique et du type de signature."""
        try:
            return address_from_public_key(self.signature_type, self.sender)
        except BlockchainError as exc:
            raise InvalidTransactionError(f"Adresse de l'expéditeur impossible à dériver : {exc}") from exc

    def to_export_dict(self):
        """
        Forme d'EXPORT (fichiers JSON de la chaîne) avec des noms explicites. ``tx_id`` et ``sender_address``
        sont dérivables : ils sont ajoutés pour la lecture et revérifiés à l'import. Aucune clé privée.
        Tolère une transaction mal formée (valeurs vides) : l'import la refusera.
        """
        def safe(func):
            try:
                return func()
            except BlockchainError:
                return ""
        data = {"version": TX_VERSION, "tx_id": safe(lambda: self.tx_id),
                "sender_address": safe(lambda: self.sender_address), "sender_public_key": self.sender,
                "recipient_address": self.recipient, "amount": self.amount, "nonce": self.nonce,
                "timestamp": self.timestamp, "signature_type": self.signature_type, "signature": self.signature}
        if self.chain_id is not None:
            data["chain_id"] = self.chain_id
        return data

    @classmethod
    def from_dict(cls, data):
        """Reconstruit une transaction (forme canonique) ; refuse tout champ manquant ou en trop."""
        base = set(_FIELDS) | {"version"}
        if not isinstance(data, dict) or set(data) not in (base, base | {"chain_id"}):
            raise InvalidTransactionError("Transaction mal formée : champs inattendus ou manquants")
        if data["version"] != TX_VERSION or isinstance(data["version"], bool):
            raise InvalidTransactionError("Version de transaction non supportée")
        tx = cls(data["sender"], data["recipient"], data["amount"], data["nonce"],
                 data["timestamp"], data["signature_type"], data["signature"], data.get("chain_id"))
        tx.validate_format()
        return tx

    @classmethod
    def from_export_dict(cls, data):
        """
        Reconstruit une transaction depuis la forme d'export. Contrôles stricts : champs exacts, version, format,
        et COHÉRENCE des champs dérivés (``sender_address`` et ``tx_id`` doivent être ceux recalculés).
        """
        base = {"version", "tx_id", "sender_address", "sender_public_key", "recipient_address", "amount", "nonce",
                "timestamp", "signature_type", "signature"}
        if not isinstance(data, dict) or set(data) not in (base, base | {"chain_id"}):
            raise InvalidTransactionError("Transaction exportée mal formée : champs inattendus ou manquants")
        if data["version"] != TX_VERSION or isinstance(data["version"], bool):
            raise InvalidTransactionError("Version de transaction non supportée")
        tx = cls(data["sender_public_key"], data["recipient_address"], data["amount"], data["nonce"],
                 data["timestamp"], data["signature_type"], data["signature"], data.get("chain_id"))
        tx.validate_format()
        if data["sender_address"] != tx.sender_address:
            raise InvalidTransactionError("sender_address incohérente avec sender_public_key")
        if data["tx_id"] != tx.tx_id:
            raise InvalidTransactionError("tx_id incohérent avec le contenu de la transaction")
        return tx

    # --- Signature ------------------------------------------------------------------------

    def sign(self, private_key):
        """
        Signe la transaction avec la clé privée de l'expéditeur (via crypto_layer). La clé privée
        n'est ni stockée ni copiée dans la transaction. Refuse une clé qui ne correspond pas à ``sender``.
        """
        scheme = get_scheme(self.signature_type)
        try:
            if scheme.public_key_hex(private_key) != self.sender:
                raise InvalidTransactionError("La clé privée ne correspond pas à la clé publique de l'expéditeur")
            self.signature = scheme.sign(private_key, self.signing_payload())
        except InvalidTransactionError:
            raise
        except (BlockchainError, ValueError, TypeError) as exc:
            raise InvalidTransactionError(f"Signature impossible : {exc}") from exc
        return self

    def verify_signature(self):
        """
        Vérifie la signature avec l'algorithme indiqué par ``signature_type``. Retourne True/False et
        ne lève jamais d'exception. Toute modification d'un champ signé après la signature donne False.
        """
        try:
            self.validate_format()
            scheme = get_scheme(self.signature_type)
            return scheme.verify(self.sender, self.signing_payload(), self.signature)
        except BlockchainError:
            return False

    # --- Divers ---------------------------------------------------------------------------

    def __eq__(self, other):
        return isinstance(other, Transaction) and self.to_dict() == other.to_dict()

    __hash__ = None   # objet mutable : on identifie une transaction par son tx_id

    def __repr__(self):
        return (f"Transaction({self.signature_type}, {self.amount} -> {self.recipient[:8]}…, "
                f"nonce={self.nonce})")
