"""
ECDSA sur secp256k1 — implémentation « from scratch » pédagogique.

Choix de conception :
    - hash du message : SHA-256 ;
    - nonce k : déterministe selon la RFC 6979 (HMAC-SHA-256). Le nonce dépend de la clé
      privée et du message : jamais de valeur aléatoire faible, jamais de réutilisation
      du même k pour deux messages différents ;
    - normalisation low-S à la signature (s <= n/2), comme dans Bitcoin (BIP 62/146) ;
    - la vérification ne lève jamais d'exception : elle répond True ou False.

AVERTISSEMENT : code pédagogique, non à temps constant (voir README).
"""

import hashlib
import hmac
import secrets

from . import elliptic_curve as ec
from .modular_arithmetic import mod_inv, mod_pow

N = ec.N          # ordre du groupe
G = ec.G          # point de base


class ECDSAError(ValueError):
    """Erreur de clé, de paramètre ou d'encodage ECDSA."""


# --- Utilitaires ------------------------------------------------------------------------

def _to_bytes(message):
    """Convertit un message ``str`` (UTF-8) ou ``bytes`` en ``bytes``."""
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, (bytes, bytearray)):
        return bytes(message)
    raise TypeError("Le message doit être de type str ou bytes")


def hash_message(message):
    """SHA-256 du message, interprété comme un entier big-endian (256 bits)."""
    return int.from_bytes(hashlib.sha256(_to_bytes(message)).digest(), "big")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


# --- Clés ---------------------------------------------------------------------------------

def is_valid_private_key(d):
    """Une clé privée valide est un entier avec 1 <= d <= n-1."""
    return _is_int(d) and 1 <= d < N


def is_valid_public_key(q, check_order=True):
    """
    Valide une clé publique Q :
        1. Q n'est pas le point à l'infini ;
        2. Q appartient à la courbe (coordonnées dans [0, p-1] et équation vérifiée) ;
        3. (si ``check_order``) n·Q = O.

    Pour secp256k1 le cofacteur vaut 1 : tout point fini de la courbe a un ordre égal à n,
    donc l'étape 3 est mathématiquement redondante. Elle est conservée pour la pédagogie ;
    ``verify`` la désactive car elle coûte une multiplication scalaire complète.
    """
    if q is ec.INFINITY or not ec.is_on_curve(q):
        return False
    if check_order:
        return ec.scalar_mult(N, q) is ec.INFINITY
    return True


def generate_private_key():
    """Clé privée uniforme dans [1, n-1], tirée du CSPRNG du système (module ``secrets``)."""
    return secrets.randbelow(N - 1) + 1


def public_key_from_private(d):
    """Clé publique Q = d·G. Lève ``ECDSAError`` si la clé privée est invalide."""
    if not is_valid_private_key(d):
        raise ECDSAError("Clé privée invalide : il faut un entier 1 <= d <= n-1")
    return ec.base_mult(d)


def generate_keypair():
    """Retourne le couple (d, Q) avec Q = d·G."""
    d = generate_private_key()
    return d, public_key_from_private(d)


def public_key_to_bytes(q, compressed=True):
    """Encodage SEC1 : 33 octets (compressé : 02/03 || x) ou 65 octets (04 || x || y)."""
    if not is_valid_public_key(q, check_order=False):
        raise ECDSAError("Clé publique invalide")
    x, y = q
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def public_key_from_bytes(data):
    """
    Décodage SEC1 (compressé ou non) avec validation complète.
    Pour un encodage compressé, y est retrouvé par racine carrée : comme p ≡ 3 (mod 4),
    √(x³+7) = (x³+7)^((p+1)/4) mod p lorsque la racine existe.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ECDSAError("L'encodage doit être de type bytes")
    data = bytes(data)
    if len(data) == 65 and data[0] == 4:
        q = (int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big"))
    elif len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= ec.P:
            raise ECDSAError("Coordonnée x hors du corps")
        y2 = (x * x * x + ec.A * x + ec.B) % ec.P
        y = mod_pow(y2, (ec.P + 1) // 4, ec.P)
        if (y * y) % ec.P != y2:
            raise ECDSAError("Cette abscisse ne correspond à aucun point de la courbe")
        if (y & 1) != (data[0] & 1):
            y = ec.P - y
        q = (x, y)
    else:
        raise ECDSAError("Encodage de clé publique invalide")
    if not is_valid_public_key(q, check_order=False):
        raise ECDSAError("Clé publique invalide (hors courbe)")
    return q


# --- RFC 6979 : génération déterministe du nonce -------------------------------------------

def _hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def _bits2int(data, qlen):
    """RFC 6979 §2.3.2 : entier formé des qlen bits de gauche de ``data``."""
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - qlen
    return value >> excess if excess > 0 else value


def rfc6979_candidates(d, message, order=N):
    """
    Générateur des nonces candidats k de la RFC 6979 §3.2 (HMAC_DRBG avec SHA-256).

    ``order`` est l'ordre q du groupe (par défaut celui de secp256k1) ; le paramètre permet
    de valider la fonction avec les vecteurs officiels de la RFC (annexe A.2.5, courbe P-256).
    Le premier candidat valide (1 <= k < q) est le nonce ; si la signature associée est
    dégénérée (r = 0 ou s = 0), on prend le candidat suivant, comme l'exige la RFC (§3.4).
    """
    qlen = order.bit_length()
    rolen = (qlen + 7) // 8
    h1 = hashlib.sha256(_to_bytes(message)).digest()
    x = d.to_bytes(rolen, "big")                                  # int2octets(d)
    h1_octets = (_bits2int(h1, qlen) % order).to_bytes(rolen, "big")  # bits2octets(h1)

    v = b"\x01" * 32                                              # étape b
    k = b"\x00" * 32                                              # étape c
    k = _hmac_sha256(k, v + b"\x00" + x + h1_octets)              # étape d
    v = _hmac_sha256(k, v)                                        # étape e
    k = _hmac_sha256(k, v + b"\x01" + x + h1_octets)              # étape f
    v = _hmac_sha256(k, v)                                        # étape g
    while True:                                                   # étape h
        t = b""
        while len(t) * 8 < qlen:
            v = _hmac_sha256(k, v)
            t += v
        candidate = _bits2int(t, qlen)
        if 1 <= candidate < order:
            yield candidate
        k = _hmac_sha256(k, v + b"\x00")                          # candidat refusé ou suivant
        v = _hmac_sha256(k, v)


def rfc6979_nonce(d, message, order=N):
    """Premier nonce déterministe RFC 6979 pour la clé privée d et le message."""
    if not (_is_int(d) and 1 <= d < order):
        raise ECDSAError("Clé privée invalide pour la génération du nonce")
    return next(rfc6979_candidates(d, message, order))


# --- Signature --------------------------------------------------------------------------------

def sign(d, message, low_s=True):
    """
    Signe ``message`` avec la clé privée d et retourne le couple (r, s).

        1. e = SHA-256(m)
        2. k = nonce RFC 6979(d, m)
        3. (x1, y1) = k·G ;  r = x1 mod n           (si r = 0 : candidat suivant)
        4. s = k⁻¹ · (e + r·d) mod n                (si s = 0 : candidat suivant)
        5. low-S : si s > n/2 alors s ← n - s       (la signature reste valide car (r, -s) l'est)
    """
    if not is_valid_private_key(d):
        raise ECDSAError("Clé privée invalide : il faut un entier 1 <= d <= n-1")
    e = hash_message(message)
    for k in rfc6979_candidates(d, message):
        r = ec.base_mult(k)[0] % N
        if r == 0:
            continue
        s = (mod_inv(k, N) * (e + r * d)) % N
        if s == 0:
            continue
        if low_s and s > N // 2:
            s = N - s
        return r, s


# --- Vérification -----------------------------------------------------------------------------

def verify(q, message, signature, require_low_s=False):
    """
    Vérifie une signature ECDSA. Retourne True (valide) ou False (invalide) ; ne lève
    jamais d'exception pour une entrée mal formée.

        1. r et s sont des entiers avec 1 <= r, s <= n-1 ;
        2. Q est une clé publique valide (point fini sur la courbe) ;
        3. e = SHA-256(m), w = s⁻¹, u1 = e·w, u2 = r·w (mod n) ;
        4. R = u1·G + u2·Q n'est pas O et r ≡ x(R) (mod n).

    Si ``require_low_s`` est vrai, les signatures avec s > n/2 sont refusées (anti-malléabilité,
    cf. Bitcoin). Par défaut elles sont acceptées, car (r, n-s) est mathématiquement valide.
    """
    try:
        if not (isinstance(signature, (tuple, list)) and len(signature) == 2):
            return False
        r, s = signature
        if not (_is_int(r) and _is_int(s)):
            return False
        if not (1 <= r < N and 1 <= s < N):
            return False
        if require_low_s and s > N // 2:
            return False
        if not is_valid_public_key(q, check_order=False):
            return False
        e = hash_message(message)
        w = mod_inv(s, N)
        u1 = (e * w) % N
        u2 = (r * w) % N
        point = ec.multi_mult(u1, G, u2, q)
        if point is ec.INFINITY:
            return False
        return point[0] % N == r
    except (TypeError, ValueError):
        return False


def verify_with_message(q, message, signature, require_low_s=False):
    """Variante lisible de ``verify`` : renvoie « Signature valide » ou « Signature invalide »."""
    return "Signature valide" if verify(q, message, signature, require_low_s) \
        else "Signature invalide"


# --- Encodages de signature -----------------------------------------------------------------------

def signature_to_bytes(signature):
    """Encodage compact r || s : exactement 64 octets (format « brut », taille fixe)."""
    r, s = signature
    if not (_is_int(r) and _is_int(s) and 0 <= r < 2**256 and 0 <= s < 2**256):
        raise ECDSAError("r et s doivent être des entiers de 256 bits au plus")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def signature_from_bytes(data):
    """Décodage r || s ; lève ``ECDSAError`` si la longueur n'est pas 64 octets."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 64:
        raise ECDSAError("Une signature compacte fait exactement 64 octets")
    return int.from_bytes(data[:32], "big"), int.from_bytes(data[32:], "big")


def _der_integer(value):
    """Encodage DER d'un entier positif : tag 02, longueur, octets minimaux (+00 si bit de signe)."""
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def signature_to_der(signature):
    """
    Encodage DER (ASN.1) de (r, s) : SEQUENCE { INTEGER r, INTEGER s }.
    Taille variable, de 8 à 72 octets selon r et s ; le plus souvent 70 à 72 octets : chaque entier
    dont le bit de poids fort vaut 1 reçoit un octet 00 de signe, et un entier plus court que
    32 octets est encodé sur moins d'octets.
    """
    r, s = signature
    if not (_is_int(r) and _is_int(s) and 0 <= r < 2**256 and 0 <= s < 2**256):
        raise ECDSAError("r et s doivent être des entiers de 256 bits au plus")
    body = _der_integer(r) + _der_integer(s)
    return b"\x30" + bytes([len(body)]) + body


def signature_from_der(data):
    """Décodage DER strict (longueurs exactes, entiers minimaux et positifs, pas d'octets en trop)."""
    if not isinstance(data, (bytes, bytearray)):
        raise ECDSAError("La signature DER doit être de type bytes")
    data = bytes(data)
    if len(data) < 8 or data[0] != 0x30 or data[1] >= 0x80 or data[1] != len(data) - 2:
        raise ECDSAError("Signature DER malformée (séquence)")
    pos, values = 2, []
    for _ in range(2):
        if pos + 2 > len(data) or data[pos] != 0x02:
            raise ECDSAError("Signature DER malformée (entier attendu)")
        length = data[pos + 1]
        body = data[pos + 2: pos + 2 + length]
        if length == 0 or length >= 0x80 or len(body) != length:
            raise ECDSAError("Signature DER malformée (longueur d'entier)")
        if body[0] & 0x80:
            raise ECDSAError("Signature DER malformée (entier négatif)")
        if length > 1 and body[0] == 0 and not body[1] & 0x80:
            raise ECDSAError("Signature DER malformée (zéros superflus)")
        values.append(int.from_bytes(body, "big"))
        pos += 2 + length
    if pos != len(data):
        raise ECDSAError("Signature DER malformée (octets en trop)")
    return values[0], values[1]
