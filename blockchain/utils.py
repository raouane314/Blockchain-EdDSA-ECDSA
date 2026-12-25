"""
Outils communs de la couche blockchain : hachage SHA-256, sérialisation déterministe,
validation stricte des encodages hexadécimaux et des entiers.

Principe de sécurité : une même donnée ne doit avoir QU'UNE SEULE représentation. Sinon, deux
représentations différentes d'une même signature donneraient deux identifiants différents
(malléabilité). C'est pourquoi l'hexadécimal accepté est strictement en minuscules.
"""

import hashlib
import json
import re
import time

# Hash « nul » utilisé comme previous_hash du bloc Genesis (aucun bloc précédent).
ZERO_HASH = "0" * 64

# Montant maximal d'une transaction ou d'une allocation (borne de robustesse : 2^63 - 1).
MAX_AMOUNT = 2**63 - 1

# Étiquettes de séparation de domaine : un message signé (ou haché) pour un usage ne peut pas
# être réutilisé pour un autre. Le préfixe identifie aussi la version du protocole.
DOMAIN_TX_SIGN = b"ARMO-EDU-CHAIN/TX-SIGN/v1\n"
DOMAIN_TX_ID = b"ARMO-EDU-CHAIN/TX-ID/v1\n"
DOMAIN_BLOCK = b"ARMO-EDU-CHAIN/BLOCK/v1\n"
DOMAIN_ALLOCATIONS = b"ARMO-EDU-CHAIN/ALLOCATIONS/v1\n"

_HEX_PAIRS = re.compile(r"(?:[0-9a-f]{2})*")


def is_strict_int(value):
    """Vrai pour un entier Python, faux pour un bool (True/False sont des int en Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_lower_hex(value, nbytes=None):
    """
    Vrai si ``value`` est une chaîne hexadécimale en minuscules, de longueur paire.
    Si ``nbytes`` est donné, elle doit représenter exactement ``nbytes`` octets.
    """
    if not isinstance(value, str) or _HEX_PAIRS.fullmatch(value) is None:
        return False
    return nbytes is None or len(value) == 2 * nbytes


def sha256_bytes(data):
    """SHA-256 de ``data`` (bytes) -> 32 octets."""
    return hashlib.sha256(data).digest()


def sha256_hex(data):
    """SHA-256 de ``data`` (bytes) -> chaîne hexadécimale de 64 caractères (minuscules)."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj):
    """
    Sérialisation JSON DÉTERMINISTE en bytes : clés triées, aucun espace, ASCII uniquement
    (les caractères non ASCII sont échappés), NaN/Infinity interdits. Deux objets égaux donnent
    toujours exactement les mêmes octets, quelle que soit la machine ou l'ordre d'insertion.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def current_timestamp():
    """Date courante en secondes Unix (entier)."""
    return int(time.time())


def short(hex_string, n=10):
    """Version abrégée d'un hash ou d'une adresse pour l'affichage : « 3fa9c1d2e4… »."""
    if not isinstance(hex_string, str):
        return str(hex_string)
    return hex_string if len(hex_string) <= n else hex_string[:n] + "…"
