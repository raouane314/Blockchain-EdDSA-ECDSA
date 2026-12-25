"""
Ed25519 avec la bibliothèque `cryptography` — primitives officielles uniquement.
Aucun algorithme n'est réimplémenté ici.
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)


def generate_keypair():
    """Retourne (clé privée, clé publique) sous forme d'objets `cryptography`."""
    private = Ed25519PrivateKey.generate()
    return private, private.public_key()


def private_key_from_seed(seed):
    """Clé privée à partir d'une graine de 32 octets (interopérabilité avec crypto_layer)."""
    return Ed25519PrivateKey.from_private_bytes(seed)


def sign(private_key, message):
    """Retourne la signature Ed25519 (64 octets)."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    return private_key.sign(message)


def verify(public_key, message, signature):
    """Retourne True si la signature est valide, False sinon."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    try:
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# --- Import / export -----------------------------------------------------------

def private_key_to_raw(private_key):
    """Graine brute de 32 octets."""
    return private_key.private_bytes(serialization.Encoding.Raw,
                                     serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())


def public_key_to_raw(public_key):
    """Clé publique brute de 32 octets."""
    return public_key.public_bytes(serialization.Encoding.Raw,
                                   serialization.PublicFormat.Raw)


def public_key_from_raw(data):
    return Ed25519PublicKey.from_public_bytes(data)


def private_key_to_pem(private_key, password=None):
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return private_key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8, enc)


def private_key_from_pem(pem, password=None):
    return serialization.load_pem_private_key(pem, password=password)


def public_key_to_pem(public_key):
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_from_pem(pem):
    return serialization.load_pem_public_key(pem)
