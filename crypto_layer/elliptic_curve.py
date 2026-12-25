"""
Courbes de Weierstrass y² = x³ + a·x + b (mod p) — implémentation « from scratch ».

La classe ``WeierstrassCurve`` est l'UNIQUE implémentation de la loi de groupe (affine) ; ``SECP256K1`` en est
l'instance utilisée par ECDSA (a = 0, b = 7) et les fonctions du module (``point_add``, ``scalar_mult``...) la
délèguent. Une courbe personnalisée (petit p pour la pédagogie) utilise exactement le même code.

Deux familles d'algorithmes de multiplication scalaire :
    - ``scalar_mult_affine`` : Double-and-Add en coordonnées affines (une inversion modulaire par addition),
      version « manuel », conservée comme référence de comparaison ;
    - ``scalar_mult`` / ``multi_mult`` / ``base_mult`` : coordonnées jacobiennes (une seule inversion à la fin),
      astuce de Shamir pour u1·G + u2·Q et table précalculée des 2^i·G pour k·G. Mêmes résultats, bien plus rapides.

Représentation :
    - un point fini est un tuple d'entiers (x, y) avec 0 <= x, y < p ;
    - le point à l'infini O (élément neutre du groupe) est ``INFINITY = None``.

Les fonctions publiques (``point_add``, ``point_double``, ``point_neg``, ``scalar_mult``)
valident leurs entrées. En interne, ``scalar_mult`` ne valide le point qu'une seule fois
puis utilise des versions sans validation : la courbe étant fermée par l'addition, le
résultat d'une addition de points valides est toujours valide.

AVERTISSEMENT : code pédagogique. Les opérations ne sont pas à temps constant
(branches dépendant du scalaire, inversion par Euclide étendu) : ne pas utiliser en production.
"""

from .modular_arithmetic import mod_inv

# --- Paramètres officiels secp256k1 (SEC 2 v2, §2.4.1) ------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F  # 2^256 - 2^32 - 977
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)                 # point de base
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # ordre de G (premier)
H = 1                        # cofacteur : tout point fini de la courbe a pour ordre N

INFINITY = None              # point à l'infini O


class InvalidPointError(ValueError):
    """Levée lorsqu'un objet n'est pas un point valide de la courbe."""


class InvalidCurveError(ValueError):
    """Levée lorsque les paramètres (p, a, b) ne définissent pas une courbe elliptique valide."""


_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n):
    """
    Test de Miller-Rabin avec les 12 premiers nombres premiers comme bases : déterministe pour n < 3,3·10^24,
    probabiliste (erreur négligeable) au-delà.
    """
    if isinstance(n, bool) or not isinstance(n, int) or n < 2:
        return False
    for q in _MR_BASES:
        if n % q == 0:
            return n == q
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in _MR_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


class WeierstrassCurve:
    """
    Courbe y² = x³ + a·x + b sur F_p (p premier > 3), non singulière (4a³ + 27b² ≢ 0 mod p).
    Points : tuples (x, y) avec 0 <= x, y < p ; point à l'infini : ``INFINITY`` (None).
    """

    def __init__(self, p, a, b, name="courbe de Weierstrass"):
        for v in (p, a, b):
            if isinstance(v, bool) or not isinstance(v, int):
                raise InvalidCurveError("Les paramètres p, a et b doivent être des entiers")
        if p <= 3 or not is_probable_prime(p):
            raise InvalidCurveError("p doit être un nombre premier supérieur à 3")
        if not (0 <= a < p and 0 <= b < p):
            raise InvalidCurveError("a et b doivent être compris entre 0 et p-1")
        if (4 * a ** 3 + 27 * b ** 2) % p == 0:
            raise InvalidCurveError("Courbe singulière : 4a³ + 27b² ≡ 0 (mod p)")
        self.p, self.a, self.b, self.name = p, a, b, name
        self._base_tables = {}

    # --- Validation ---------------------------------------------------------------------

    def is_on_curve(self, point):
        """Vrai pour le point à l'infini ou un couple (x, y) d'entiers de [0, p-1] vérifiant l'équation. Ne lève jamais."""
        if point is INFINITY:
            return True
        if not (isinstance(point, tuple) and len(point) == 2):
            return False
        x, y = point
        if isinstance(x, bool) or isinstance(y, bool) or not (isinstance(x, int) and isinstance(y, int)):
            return False
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def validate_point(self, point):
        if not self.is_on_curve(point):
            raise InvalidPointError(f"Le point n'appartient pas à la courbe {self.name}")

    # --- Loi de groupe affine (sans validation) -------------------------------------------

    def _double(self, point):
        """
        Doublement 2P. Pente de la tangente : λ = (3x² + a) / (2y) ; x3 = λ² - 2x ; y3 = λ(x - x3) - y.
        Si y = 0 la tangente est verticale : 2P = O.
        """
        if point is INFINITY:
            return INFINITY
        x, y = point
        if y == 0:
            return INFINITY
        p = self.p
        lam = ((3 * x * x + self.a) * mod_inv(2 * y, p)) % p
        x3 = (lam * lam - 2 * x) % p
        return (x3, (lam * (x - x3) - y) % p)

    def _add(self, p1, p2):
        """
        Addition P1 + P2. Cas traités dans l'ordre :
          1. O + Q = Q  et  P + O = P (élément neutre) ;
          2. même abscisse : P + (-P) = O (points opposés), sinon P + P = doublement ;
          3. cas général : λ = (y2 - y1)/(x2 - x1) ;  x3 = λ² - x1 - x2 ;  y3 = λ(x1 - x3) - y1.
        """
        if p1 is INFINITY:
            return p2
        if p2 is INFINITY:
            return p1
        p = self.p
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return INFINITY
            return self._double(p1)
        lam = ((y2 - y1) * mod_inv(x2 - x1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def neg(self, point):
        """Opposé : -(x, y) = (x, -y mod p) et -O = O."""
        self.validate_point(point)
        return INFINITY if point is INFINITY else (point[0], (-point[1]) % self.p)

    def double(self, point):
        self.validate_point(point)
        return self._double(point)

    def add(self, p1, p2):
        self.validate_point(p1)
        self.validate_point(p2)
        return self._add(p1, p2)

    def scalar_mult_affine(self, k, point):
        """
        k·P par Double-and-Add en coordonnées affines (bits de k du poids faible au poids fort).
        Invariant : ``result + k_restant · addend`` vaut k·P. Scalaire négatif : (-k)·(-P) ; k = 0 donne O.
        """
        k, point = self._prepare_scalar(k, point)
        result, addend = INFINITY, point
        while k:
            if k & 1:
                result = self._add(result, addend)
            addend = self._double(addend)
            k >>= 1
        return result

    def _prepare_scalar(self, k, point):
        if isinstance(k, bool) or not isinstance(k, int):
            raise TypeError("Le scalaire doit être un entier")
        self.validate_point(point)
        if k < 0:
            k, point = -k, self.neg(point)
        return k, point

    # --- Coordonnées jacobiennes : (X, Y, Z) représente x = X/Z², y = Y/Z³ ; Z = 0 : infini ---------

    def _jac_double(self, pt):
        x, y, z = pt
        if z == 0 or y == 0:
            return (1, 1, 0)
        p = self.p
        yy = y * y % p
        s = 4 * x * yy % p
        m = (3 * x * x + self.a * pow(z, 4, p)) % p
        x3 = (m * m - 2 * s) % p
        return (x3, (m * (s - x3) - 8 * yy * yy) % p, 2 * y * z % p)

    def _jac_add(self, p1, p2):
        x1, y1, z1 = p1
        x2, y2, z2 = p2
        if z1 == 0:
            return p2
        if z2 == 0:
            return p1
        p = self.p
        z1z1, z2z2 = z1 * z1 % p, z2 * z2 % p
        u1, u2 = x1 * z2z2 % p, x2 * z1z1 % p
        s1, s2 = y1 * z2 * z2z2 % p, y2 * z1 * z1z1 % p
        if u1 == u2:
            return self._jac_double(p1) if s1 == s2 else (1, 1, 0)
        h, r = (u2 - u1) % p, (s2 - s1) % p
        hh = h * h % p
        hhh = h * hh % p
        v = u1 * hh % p
        x3 = (r * r - hhh - 2 * v) % p
        return (x3, (r * (v - x3) - s1 * hhh) % p, h * z1 * z2 % p)

    def _to_jac(self, point):
        return (1, 1, 0) if point is INFINITY else (point[0], point[1], 1)

    def _from_jac(self, pt):
        x, y, z = pt
        if z == 0:
            return INFINITY
        zi = mod_inv(z, self.p)
        zi2 = zi * zi % self.p
        return (x * zi2 % self.p, y * zi2 * zi % self.p)

    def scalar_mult(self, k, point):
        """k·P en coordonnées jacobiennes (Double-and-Add de gauche à droite, une seule inversion à la fin)."""
        k, point = self._prepare_scalar(k, point)
        if k == 0 or point is INFINITY:
            return INFINITY
        base = self._to_jac(point)
        result = (1, 1, 0)
        for bit in bin(k)[2:]:
            result = self._jac_double(result)
            if bit == "1":
                result = self._jac_add(result, base)
        return self._from_jac(result)

    def multi_mult(self, u1, p1, u2, p2):
        """u1·P1 + u2·P2 par l'astuce de Shamir : une seule suite de doublements pour les deux scalaires."""
        u1, p1 = self._prepare_scalar(u1, p1)
        u2, p2 = self._prepare_scalar(u2, p2)
        j1, j2 = self._to_jac(p1), self._to_jac(p2)
        j12 = self._jac_add(j1, j2)
        table = {(1, 0): j1, (0, 1): j2, (1, 1): j12}
        result = (1, 1, 0)
        for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
            result = self._jac_double(result)
            pair = ((u1 >> i) & 1, (u2 >> i) & 1)
            if pair != (0, 0):
                result = self._jac_add(result, table[pair])
        return self._from_jac(result)

    def base_mult(self, k, generator):
        """
        k·G pour un point de base fixe : table des 2^i·G (calculée une seule fois), donc aucune doublement à
        l'exécution : on additionne les entrées correspondant aux bits à 1 de k.
        """
        k, generator = self._prepare_scalar(k, generator)
        if k == 0 or generator is INFINITY:
            return INFINITY
        table = self._base_tables.get(generator)
        if table is None or len(table) < k.bit_length():
            table, cur = [], self._to_jac(generator)
            for _ in range(max(k.bit_length(), 256)):
                table.append(self._from_jac(cur))
                cur = self._jac_double(cur)
            self._base_tables[generator] = table
        result = (1, 1, 0)
        for i in range(k.bit_length()):
            if (k >> i) & 1:
                result = self._jac_add(result, self._to_jac(table[i]))
        return self._from_jac(result)


SECP256K1 = WeierstrassCurve(P, A, B, "secp256k1")

# Compatibilité : opérations internes sans validation (utilisées par les tests)
_double = SECP256K1._double
_add = SECP256K1._add


# --- Fonctions publiques du module (secp256k1) ------------------------------------------

def is_infinity(point):
    """Vrai si ``point`` est le point à l'infini."""
    return point is INFINITY


def is_on_curve(point):
    """Appartenance à secp256k1 (point à l'infini inclus). Ne lève jamais d'exception."""
    return SECP256K1.is_on_curve(point)


def validate_point(point):
    """Lève ``InvalidPointError`` si ``point`` n'appartient pas à la courbe."""
    SECP256K1.validate_point(point)


def point_neg(point):
    """Opposé : -(x, y) = (x, -y mod p) et -O = O."""
    return SECP256K1.neg(point)


def point_double(point):
    """Doublement 2P d'un point valide."""
    return SECP256K1.double(point)


def point_add(p1, p2):
    """Addition P1 + P2 de deux points valides (loi de groupe de la courbe)."""
    return SECP256K1.add(p1, p2)


def scalar_mult_affine(k, point):
    """k·P, Double-and-Add affine (version pédagogique de référence)."""
    return SECP256K1.scalar_mult_affine(k, point)


def scalar_mult(k, point):
    """k·P (coordonnées jacobiennes). Même résultat que ``scalar_mult_affine``, nettement plus rapide."""
    return SECP256K1.scalar_mult(k, point)


def multi_mult(u1, p1, u2, p2):
    """u1·P1 + u2·P2 (astuce de Shamir) : cœur de la vérification ECDSA."""
    return SECP256K1.multi_mult(u1, p1, u2, p2)


def base_mult(k):
    """k·G avec table précalculée des 2^i·G : cœur de la signature ECDSA et de la dérivation de clé publique."""
    return SECP256K1.base_mult(k, G)
