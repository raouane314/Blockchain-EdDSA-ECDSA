"""
Arithmétique modulaire — implémentation « from scratch ».

Toutes les fonctions travaillent sur des entiers Python (précision arbitraire).
Les fonctions de ce module n'utilisent ni ``pow(a, -1, n)`` ni ``math.gcd`` :
elles réimplémentent volontairement les algorithmes pour des raisons pédagogiques.

ATTENTION : ces implémentations ne sont pas à temps constant (voir README).
"""


class ModularInverseError(ValueError):
    """Levée lorsque l'inverse modulaire n'existe pas (pgcd(a, n) != 1)."""


def _check_int(*values):
    """Vérifie que toutes les valeurs sont de vrais entiers (bool exclu)."""
    for v in values:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TypeError(f"Entier attendu, reçu : {type(v).__name__}")


def _check_modulus(n):
    """Vérifie que le module est un entier strictement positif."""
    _check_int(n)
    if n <= 0:
        raise ValueError("Le module doit être un entier strictement positif")


def mod_add(a, b, n):
    """Addition modulaire : (a + b) mod n."""
    _check_int(a, b)
    _check_modulus(n)
    return (a + b) % n


def mod_sub(a, b, n):
    """Soustraction modulaire : (a - b) mod n (résultat dans [0, n-1])."""
    _check_int(a, b)
    _check_modulus(n)
    return (a - b) % n


def mod_mul(a, b, n):
    """Multiplication modulaire : (a * b) mod n."""
    _check_int(a, b)
    _check_modulus(n)
    return (a * b) % n


def mod_pow(base, exp, n):
    """
    Exponentiation modulaire rapide (square-and-multiply, de droite à gauche).

    On parcourt les bits de l'exposant : à chaque étape on élève la base au
    carré, et on multiplie le résultat par la base courante quand le bit vaut 1.
    Complexité : O(log exp) multiplications modulaires.
    Un exposant négatif est géré via l'inverse modulaire.
    """
    _check_int(base, exp)
    _check_modulus(n)
    if exp < 0:
        base = mod_inv(base, n)
        exp = -exp
    result = 1 % n
    base %= n
    while exp > 0:
        if exp & 1:                      # bit courant à 1 -> on multiplie
            result = (result * base) % n
        base = (base * base) % n         # on élève la base au carré
        exp >>= 1
    return result


def gcd(a, b):
    """PGCD par l'algorithme d'Euclide : pgcd(a, b) = pgcd(b, a mod b)."""
    _check_int(a, b)
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a, b):
    """
    Algorithme d'Euclide étendu.

    Retourne (g, x, y) tels que  a*x + b*y = g = pgcd(a, b)  (identité de Bézout).
    Version itérative : on maintient les invariants
        r_i = a*s_i + b*t_i
    avec (r0, s0, t0) = (a, 1, 0) et (r1, s1, t1) = (b, 0, 1).
    """
    _check_int(a, b)
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:                        # on normalise pour avoir g >= 0
        old_r, old_s, old_t = -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inv(a, n):
    """
    Inverse modulaire de a modulo n : x tel que a*x ≡ 1 (mod n).

    Existe si et seulement si pgcd(a, n) = 1. On utilise Bézout :
    a*x + n*y = 1  =>  a*x ≡ 1 (mod n).
    Lève ModularInverseError si l'inverse n'existe pas.
    """
    _check_int(a)
    _check_modulus(n)
    g, x, _ = extended_gcd(a % n, n)
    if g != 1:
        raise ModularInverseError(f"{a} n'est pas inversible modulo {n} (pgcd = {g})")
    return x % n


def mod_div(a, b, n):
    """
    Division modulaire : a / b mod n = a * b^-1 mod n.

    Définie uniquement si b est inversible modulo n (pgcd(b, n) = 1),
    sinon lève ModularInverseError.
    """
    _check_int(a, b)
    _check_modulus(n)
    return (a * mod_inv(b, n)) % n
