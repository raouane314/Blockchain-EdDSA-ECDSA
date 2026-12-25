"""
Ed25519 (EdDSA, RFC 8032 §5.1) — implémentation « from scratch » pédagogique.

Courbe d'Edwards tordue (Edwards25519) :  -x² + y² = 1 + d·x²·y²   sur F_p, p = 2^255 - 19.
Les points sont en coordonnées étendues (X, Y, Z, T) avec x = X/Z, y = Y/Z, x·y = T/Z, ce
qui évite une inversion modulaire à chaque addition. Le neutre est (0, 1).

Étapes de la signature (RFC 8032 §5.1.6) :
    h = SHA-512(secret) ;  a = clamp(h[0:32]) ;  prefix = h[32:64] ;  A = a·B
    r = SHA-512(prefix || M) mod L ;  R = r·B ;  k = SHA-512(R || A || M) mod L
    S = (r + k·a) mod L ;  signature = R || S  (64 octets)

AVERTISSEMENT : code pédagogique, non à temps constant (voir README).
"""

import hashlib
import secrets

from .modular_arithmetic import mod_inv, mod_pow

# --- Paramètres Ed25519 (RFC 8032 §5.1) --------------------------------------------------------
P = 2**255 - 19                                          # caractéristique du corps
L = 2**252 + 27742317777372353535851937790883648493       # ordre du sous-groupe premier de B
COFACTOR = 8
D = (-121665 * mod_inv(121666, P)) % P                    # d = -121665/121666 mod p
SQRT_M1 = mod_pow(2, (P - 1) // 4, P)                     # √-1 mod p (utile pour la racine de x²)
_BY = (4 * mod_inv(5, P)) % P                             # y du point de base : 4/5


class EdDSAError(ValueError):
    """Erreur de clé, de paramètre ou d'encodage Ed25519."""


def recover_x(y, sign):
    """
    Retrouve l'abscisse x à partir de y et du bit de signe (RFC 8032 §5.1.3).
    De l'équation de la courbe : x² = (y² - 1) / (d·y² + 1). Retourne None si y n'est pas
    canonique (y >= p), si x² n'a pas de racine, ou si x = 0 avec un bit de signe à 1.
    """
    if y >= P:
        return None
    x2 = ((y * y - 1) * mod_inv(D * y * y + 1, P)) % P
    if x2 == 0:
        return None if sign else 0
    x = mod_pow(x2, (P + 3) // 8, P)             # candidat de racine (p ≡ 5 mod 8)
    if (x * x - x2) % P != 0:
        x = (x * SQRT_M1) % P
    if (x * x - x2) % P != 0:
        return None                               # x² n'est pas un carré : y invalide
    if (x & 1) != sign:
        x = P - x
    return x


_BX = recover_x(_BY, 0)
B = (_BX, _BY, 1, (_BX * _BY) % P)   # point de base (coordonnées étendues)
IDENTITY = (0, 1, 1, 0)              # élément neutre (0, 1)


# --- Loi de groupe ------------------------------------------------------------------------------

def point_add(p1, p2):
    """
    Addition unifiée sur la courbe d'Edwards tordue (a = -1), formules étendues
    « add-2008-hwcd-3 » de Hisil–Wong–Carter–Dawson. Cette loi est complète : elle est valable
    pour tout couple de points (y compris P + P, P + neutre et P + (-P)) sans cas particulier.
    """
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * t1 * t2 * D) % P
    d = (2 * z1 * z2) % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def point_double(point):
    """
    Doublement dédié 2P (formules « dbl-2008-hwcd » pour a = -1) : moins coûteux que l'addition unifiée.
        A = X², B = Y², C = 2Z², D = -A, E = (X+Y)² - A - B, G = D + B, F = G - C, H = D - B
        X3 = E·F, Y3 = G·H, T3 = E·H, Z3 = F·G
    """
    x1, y1, z1, _ = point
    a, b, c = (x1 * x1) % P, (y1 * y1) % P, (2 * z1 * z1) % P
    d = (-a) % P
    e = ((x1 + y1) * (x1 + y1) - a - b) % P
    g = (d + b) % P
    f, h = (g - c) % P, (d - b) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def point_neg(point):
    """Opposé : -(x, y) = (-x, y)."""
    x, y, z, t = point
    return ((-x) % P, y, z, (-t) % P)


def scalar_mult(k, point):
    """Multiplication scalaire k·P (k >= 0) par Double-and-Add, bits de k du plus faible au plus fort."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 0:
        raise EdDSAError("Le scalaire doit être un entier positif")
    result = IDENTITY
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result


_BASE_TABLE = []      # 2^i·B, calculée une seule fois (paresseusement)


def base_mult(k):
    """
    k·B (k >= 0) avec la table précalculée des 2^i·B : aucun doublement à l'exécution, on additionne
    seulement les entrées correspondant aux bits à 1 de k. Même résultat que ``scalar_mult(k, B)``.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k < 0:
        raise EdDSAError("Le scalaire doit être un entier positif")
    while len(_BASE_TABLE) < max(k.bit_length(), 256):
        _BASE_TABLE.append(B if not _BASE_TABLE else point_double(_BASE_TABLE[-1]))
    result = IDENTITY
    for i in range(k.bit_length()):
        if (k >> i) & 1:
            result = point_add(result, _BASE_TABLE[i])
    return result


def to_affine(point):
    """Coordonnées affines (x, y) d'un point en coordonnées étendues (x = X/Z, y = Y/Z)."""
    zi = mod_inv(point[2], P)
    return (point[0] * zi) % P, (point[1] * zi) % P


def from_affine(x, y):
    """Point en coordonnées étendues (x, y, 1, x·y) à partir de coordonnées affines (non validé : voir is_on_curve)."""
    return (x % P, y % P, 1, (x * y) % P)


def points_equal(p1, p2):
    """Égalité projective : X1·Z2 = X2·Z1 et Y1·Z2 = Y2·Z1 (mod p)."""
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % P == 0 and
            (p1[1] * p2[2] - p2[1] * p1[2]) % P == 0)


def is_on_curve(point):
    """Vérifie -x² + y² = 1 + d·x²·y² et la cohérence x·y = T/Z du point en coordonnées étendues."""
    try:
        x, y, z, t = point
    except (TypeError, ValueError):
        return False
    if not all(isinstance(c, int) and not isinstance(c, bool) for c in (x, y, z, t)):
        return False
    if z % P == 0:
        return False
    zi = mod_inv(z, P)
    xa, ya = (x * zi) % P, (y * zi) % P
    on_curve = (-xa * xa + ya * ya - 1 - D * xa * xa * ya * ya) % P == 0
    return on_curve and (xa * ya - t * zi) % P == 0


def is_small_order(point):
    """Vrai si 8·P = neutre, c.-à-d. si l'ordre de P divise le cofacteur 8 (point « faible »)."""
    return points_equal(scalar_mult(COFACTOR, point), IDENTITY)


# --- Encodage des points (RFC 8032 §5.1.2 et §5.1.3) -----------------------------------------------

def point_compress(point):
    """32 octets little-endian : y sur 255 bits, le bit 255 contient la parité de x."""
    zi = mod_inv(point[2], P)
    x = (point[0] * zi) % P
    y = (point[1] * zi) % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def point_decompress(data):
    """
    Décode 32 octets en point ; retourne None si l'encodage est invalide : mauvaise longueur,
    y >= p (non canonique), ou y sans abscisse correspondante sur la courbe.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)


# --- Clés -----------------------------------------------------------------------------------------------

def _sha512(data):
    return hashlib.sha512(data).digest()


def clamp_scalar(h32):
    """
    « Clamping » du scalaire secret (RFC 8032 §5.1.5), sur les 32 premiers octets de SHA-512 :
        - 3 bits de poids faible à 0  : le scalaire est un multiple du cofacteur 8 ;
        - bit 255 à 0 et bit 254 à 1  : le scalaire a toujours la même longueur (254 bits).
    """
    a = bytearray(h32)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def generate_secret_key():
    """Graine secrète de 32 octets tirée du CSPRNG du système."""
    return secrets.token_bytes(32)


def _check_secret(secret):
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != 32:
        raise EdDSAError("La clé secrète Ed25519 doit être de type bytes et faire 32 octets")
    return bytes(secret)


def expand_secret(secret):
    """Retourne (a, prefix) : scalaire clampé et préfixe de 32 octets pour le nonce."""
    h = _sha512(_check_secret(secret))
    return clamp_scalar(h[:32]), h[32:]


def public_key_from_secret(secret):
    """Clé publique A = a·B, encodée sur 32 octets."""
    a, _ = expand_secret(secret)
    return point_compress(base_mult(a))


def generate_keypair():
    """Retourne (graine secrète de 32 octets, clé publique de 32 octets)."""
    secret = generate_secret_key()
    return secret, public_key_from_secret(secret)


# --- Signature et vérification -------------------------------------------------------------------------------

def _to_bytes(message):
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, (bytes, bytearray)):
        return bytes(message)
    raise TypeError("Le message doit être de type str ou bytes")


def _hash_to_scalar(data):
    """SHA-512 interprété en little-endian puis réduit modulo L."""
    return int.from_bytes(_sha512(data), "little") % L


def sign(secret, message):
    """
    Signature Ed25519 « pure » (RFC 8032 §5.1.6) ; retourne R || S sur 64 octets.
    Le nonce r = SHA-512(prefix || M) mod L est déterministe : deux signatures du même
    message avec la même clé sont identiques.
    """
    message = _to_bytes(message)
    a, prefix = expand_secret(secret)
    public = point_compress(base_mult(a))
    r = _hash_to_scalar(prefix + message)
    R = point_compress(base_mult(r))
    k = _hash_to_scalar(R + public + message)
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def verify(public, message, signature, strict=True):
    """
    Vérification Ed25519 (RFC 8032 §5.1.7). Retourne True ou False ; ne lève jamais d'exception.

        1. A (32 o) et R (32 o) se décodent en points de la courbe ; S = int(sig[32:64]) < L ;
        2. k = SHA-512(R || A || M) mod L ;
        3. équation avec cofacteur : 8·S·B = 8·R + 8·k·A.

    ``strict=True`` (défaut) refuse en plus les clés publiques A et les points R d'ordre
    inférieur ou égal à 8 : avec A = neutre, une « signature » (R = neutre, S = 0) vérifierait
    sinon l'équation pour n'importe quel message. La RFC n'impose pas ce contrôle supplémentaire.
    """
    try:
        message = _to_bytes(message)
        if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        public, signature = bytes(public), bytes(signature)
        A_point = point_decompress(public)
        R_point = point_decompress(signature[:32])
        if A_point is None or R_point is None:
            return False
        S = int.from_bytes(signature[32:], "little")
        if S >= L:                                   # malléabilité : S doit être canonique
            return False
        if strict and (is_small_order(A_point) or is_small_order(R_point)):
            return False
        k = _hash_to_scalar(signature[:32] + public + message)
        left = base_mult(COFACTOR * S)
        right = point_add(scalar_mult(COFACTOR, R_point), scalar_mult(COFACTOR * k, A_point))
        return points_equal(left, right)
    except (TypeError, ValueError):
        return False
