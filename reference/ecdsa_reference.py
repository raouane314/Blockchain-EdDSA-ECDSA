"""
ECDSA (secp256k1) avec la bibliothèque `cryptography` — primitives officielles uniquement.
Aucun algorithme n'est réimplémenté ici.
"""

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

CURVE = ec.SECP256K1()


def generate_keypair():
    """Retourne (clé privée, clé publique) sous forme d'objets `cryptography`."""
    private = ec.generate_private_key(CURVE)
    return private, private.public_key()


def private_key_from_int(d):
    """Construit une clé privée à partir de l'entier d (interopérabilité)."""
    return ec.derive_private_key(d, CURVE)


def public_key_from_point(x, y):
    """Construit une clé publique à partir de coordonnées (lève ValueError si hors courbe)."""
    return ec.EllipticCurvePublicNumbers(x, y, CURVE).public_key()


def sign(private_key, message, deterministic=False):
    """
    Signature ECDSA/SHA-256 ; retourne la signature encodée en DER.

    ``deterministic=True`` demande à OpenSSL le nonce déterministe de la RFC 6979 (nécessite
    cryptography >= 43 et OpenSSL >= 3.2) ; ``supports_deterministic_signing()`` permet de tester.
    La bibliothèque ne normalise pas low-S : s peut être supérieur à n/2.
    """
    if isinstance(message, str):
        message = message.encode("utf-8")
    if deterministic:
        return private_key.sign(
            message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))


def supports_deterministic_signing():
    """Vrai si la bibliothèque installée sait signer avec le nonce RFC 6979."""
    try:
        key = ec.derive_private_key(1, CURVE)
        key.sign(b"test", ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return True
    except (TypeError, ValueError, NotImplementedError, UnsupportedAlgorithm):
        return False


def verify(public_key, message, signature):
    """Retourne True si la signature DER est valide, False sinon."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def rs_to_der(r, s):
    """Convertit (r, s) en signature DER."""
    return encode_dss_signature(r, s)


def der_to_rs(signature):
    """Convertit une signature DER en (r, s)."""
    return decode_dss_signature(signature)


# --- Import / export -----------------------------------------------------------

def private_key_to_pem(private_key, password=None):
    """Export PEM PKCS#8 (chiffré si un mot de passe `bytes` est fourni)."""
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return private_key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8, enc)


def private_key_from_pem(pem, password=None):
    return serialization.load_pem_private_key(pem, password=password)


def public_key_to_pem(public_key):
    """Export PEM SubjectPublicKeyInfo."""
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_from_pem(pem):
    return serialization.load_pem_public_key(pem)


def public_key_to_bytes(public_key, compressed=True):
    """Export SEC1 (33 octets compressé, 65 non compressé)."""
    fmt = (serialization.PublicFormat.CompressedPoint if compressed
           else serialization.PublicFormat.UncompressedPoint)
    return public_key.public_bytes(serialization.Encoding.X962, fmt)


def public_key_from_bytes(data):
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)
