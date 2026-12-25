"""
Adaptateurs de signature : le pont entre la blockchain et la couche cryptographique A/B.

Ce module ne réimplémente AUCUN algorithme : il appelle ``crypto_layer.ecdsa`` et
``crypto_layer.eddsa`` et se contente d'adapter les formats (clés et signatures en hexadécimal).

Les deux algorithmes n'ont PAS les mêmes formats :

    ECDSA (secp256k1) : clé publique = point SEC1 compressé, 33 octets (02/03 || x)
                        signature    = r || s, 64 octets (s normalisé en « low-S »)
    EdDSA (Ed25519)   : clé publique = point compressé RFC 8032, 32 octets
                        signature    = R || S, 64 octets

Le champ ``signature_type`` d'une transaction choisit l'adaptateur. Il est signé avec la transaction
(voir transaction.py), ce qui empêche de présenter une signature ECDSA comme une signature EdDSA.
"""

from crypto_layer import ecdsa, eddsa

from .errors import SignatureFormatError
from .utils import is_lower_hex, sha256_hex

ECDSA = "ECDSA"
EDDSA = "EdDSA"


def _parse_hex(value, nbytes, what):
    """Décode un hexadécimal strict (minuscules, longueur exacte) ou lève SignatureFormatError."""
    if not is_lower_hex(value, nbytes):
        raise SignatureFormatError(
            f"{what} invalide : {nbytes} octets en hexadécimal minuscule attendus")
    return bytes.fromhex(value)


class ECDSAScheme:
    """ECDSA sur secp256k1 (SHA-256, nonce RFC 6979, low-S)."""

    name = ECDSA
    public_key_size = 33
    signature_size = 64

    def generate_private_key(self):
        return ecdsa.generate_private_key()                      # entier d, 1 <= d <= n-1

    def public_key_hex(self, private_key):
        q = ecdsa.public_key_from_private(private_key)           # Q = d·G
        return ecdsa.public_key_to_bytes(q, compressed=True).hex()

    def check_public_key(self, public_key_hex):
        """Lève SignatureFormatError si la clé publique n'est pas un point valide de la courbe."""
        raw = _parse_hex(public_key_hex, self.public_key_size, "Clé publique ECDSA")
        try:
            return ecdsa.public_key_from_bytes(raw)              # valide aussi l'appartenance à la courbe
        except ecdsa.ECDSAError as exc:
            raise SignatureFormatError(f"Clé publique ECDSA invalide : {exc}") from exc

    def sign(self, private_key, message):
        signature = ecdsa.sign(private_key, message)             # (r, s) avec s <= n/2
        return ecdsa.signature_to_bytes(signature).hex()

    def verify(self, public_key_hex, message, signature_hex):
        """True/False, sans jamais lever d'exception. Impose low-S (anti-malléabilité)."""
        try:
            q = self.check_public_key(public_key_hex)
            raw = _parse_hex(signature_hex, self.signature_size, "Signature ECDSA")
            signature = ecdsa.signature_from_bytes(raw)
            return ecdsa.verify(q, message, signature, require_low_s=True)
        except (SignatureFormatError, ecdsa.ECDSAError, ValueError, TypeError):
            return False


class EdDSAScheme:
    """EdDSA sur Ed25519 (RFC 8032), vérification stricte (S < L, points d'ordre faible refusés)."""

    name = EDDSA
    public_key_size = 32
    signature_size = 64

    def generate_private_key(self):
        return eddsa.generate_secret_key()                       # graine de 32 octets

    def public_key_hex(self, private_key):
        return eddsa.public_key_from_secret(private_key).hex()

    def check_public_key(self, public_key_hex):
        """Lève SignatureFormatError si la clé publique n'est pas un point Ed25519 valide."""
        raw = _parse_hex(public_key_hex, self.public_key_size, "Clé publique Ed25519")
        if eddsa.point_decompress(raw) is None:
            raise SignatureFormatError("Clé publique Ed25519 invalide : point non décodable")
        return raw

    def sign(self, private_key, message):
        return eddsa.sign(private_key, message).hex()

    def verify(self, public_key_hex, message, signature_hex):
        """True/False, sans jamais lever d'exception."""
        try:
            public = self.check_public_key(public_key_hex)
            raw = _parse_hex(signature_hex, self.signature_size, "Signature Ed25519")
            return eddsa.verify(public, message, raw, strict=True)
        except (SignatureFormatError, eddsa.EdDSAError, ValueError, TypeError):
            return False


# Registre : signature_type -> adaptateur. Ajouter un algorithme = ajouter une entrée ici.
SCHEMES = {ECDSA: ECDSAScheme(), EDDSA: EdDSAScheme()}


def get_scheme(signature_type):
    """Retourne l'adaptateur du type de signature, ou lève SignatureFormatError si inconnu."""
    if not isinstance(signature_type, str) or signature_type not in SCHEMES:
        raise SignatureFormatError(
            f"Type de signature inconnu : {signature_type!r} (attendu : {', '.join(SCHEMES)})")
    return SCHEMES[signature_type]


def address_from_public_key(signature_type, public_key_hex):
    """
    Adresse (identifiant de compte) = SHA-256( type ‖ ":" ‖ clé publique ), en hexadécimal.

    Inclure le type dans le hachage donne à chaque algorithme son propre espace d'adresses.
    Une adresse est un hash : elle ne révèle la clé publique qu'au moment de la première
    dépense, et ne permet pas de retrouver la clé privée.
    """
    scheme = get_scheme(signature_type)
    raw = _parse_hex(public_key_hex, scheme.public_key_size, "Clé publique")
    return sha256_hex(signature_type.encode("ascii") + b":" + raw)
