"""
Module « Opérations sur les courbes elliptiques ».

L'utilisateur choisit la courbe et saisit uniquement des scalaires (P = k1·G, Q = k2·G) ; le programme exécute AUTOMATIQUEMENT toutes les
opérations applicables (appartenance, addition, doublement, opposé, multiplication scalaire) et signale celles qui ne
peuvent pas être effectuées. Aucun calcul n'est réécrit ici : on réutilise ``crypto_layer.elliptic_curve`` (courbes de
Weierstrass : secp256k1 et courbe personnalisée) et ``crypto_layer.eddsa`` (courbe d'Edwards tordue Ed25519).

Les formules dépendent de la famille de courbe et ne sont JAMAIS mélangées :
    Weierstrass  y² = x³ + ax + b : neutre = point à l'infini O, opposé (x, -y), addition par pente (cas particuliers)
    Edwards tordue -x² + y² = 1 + d·x²·y² : neutre (0, 1), opposé (-x, y), addition unifiée et complète (pas de pente)
"""

from crypto_layer import eddsa
from crypto_layer import elliptic_curve as ec
from crypto_layer.modular_arithmetic import mod_div

from . import curve_demos as demos
from . import curve_lessons as lessons

CURVES = {1: "secp256k1 (Weierstrass : y² = x³ + 7 mod p)",
          2: "Ed25519 (Edwards tordue : -x² + y² = 1 + d·x²·y² mod p)",
          3: "Courbe de Weierstrass personnalisée (y² = x³ + a·x + b mod p)",
          4: "Courbe pédagogique (y² = x³ + 2x + 2 mod 17, point de base (5, 1) d'ordre 19)"}
ORDER_SEARCH_MAX_P = 50_000                      # au-delà, l'ordre d'un point n'est pas calculé par énumération


class ParseError(ValueError):
    """Entier mal formé saisi par l'utilisateur."""


def parse_int(raw, what="valeur"):
    """Entier décimal ou hexadécimal (0x...). Lève ``ParseError`` avec un message clair sans citer la saisie."""
    raw = raw.strip().replace("_", "")
    try:
        return int(raw, 16) if raw.lower().startswith(("0x", "-0x")) else int(raw, 10)
    except ValueError:
        raise ParseError(f"{what} invalide : entier décimal ou hexadécimal (0x...) attendu") from None


# --- Adaptateurs : une interface commune, des formules propres à chaque famille ---------------------------------------

class WeierstrassFamily:
    """Courbe de Weierstrass (secp256k1 ou personnalisée) : points = (x, y) ou None (point à l'infini)."""
    family = "Weierstrass"
    neutral_name = "O (point à l'infini)"

    def __init__(self, curve, base=None, order=None):
        self.curve, self.base, self.order, self.name = curve, base, order, curve.name
        self.modulus = curve.p
        self.group_multiple = order            # un multiple de l'ordre de tout point (secp256k1 : cofacteur 1)
        self.group_multiple_label = "n·P = neutre (n = ordre du groupe de secp256k1)"
        self.equation = f"y² = x³ + {curve.a}·x + {curve.b} (mod {curve.p})" if curve.p < 2 ** 64 else \
            f"y² = x³ + {curve.a}·x + {curve.b} (mod p)"

    def is_on_curve(self, pt):
        return self.curve.is_on_curve(pt)

    def is_neutral(self, pt):
        return pt is ec.INFINITY

    def neutral(self):
        return ec.INFINITY

    def add(self, p1, p2):
        return self.curve.add(p1, p2)

    def double(self, pt):
        return self.curve.double(pt)

    def neg(self, pt):
        return self.curve.neg(pt)

    def mult(self, k, pt):
        return self.curve.scalar_mult(k, pt)

    def equal(self, p1, p2):
        return p1 == p2

    def explain(self):
        return ["Addition : λ = (y2 - y1)/(x2 - x1), x3 = λ² - x1 - x2, y3 = λ(x1 - x3) - y1 ; P + (-P) = O",
                "Doublement : λ = (3x² + a)/(2y), x3 = λ² - 2x, y3 = λ(x - x3) - y ; si y = 0 alors 2P = O",
                "Opposé : -(x, y) = (x, -y) ; Multiplication : Double-and-Add en coordonnées jacobiennes"]


class EdwardsFamily:
    """Ed25519 : points en coordonnées affines (x, y) côté utilisateur, étendues (X, Y, Z, T) en interne."""
    family = "Edwards tordue"
    neutral_name = "(0, 1)"
    name = "Ed25519"
    modulus = eddsa.P
    equation = "-x² + y² = 1 + d·x²·y² (mod p), p = 2^255 - 19, d = -121665/121666"
    order = eddsa.L
    group_multiple = eddsa.COFACTOR * eddsa.L        # 8·L : tout point de la courbe (cofacteur 8) l'annule
    group_multiple_label = "(8·L)·P = neutre (cofacteur 8 × ordre L du sous-groupe premier)"
    base = eddsa.to_affine(eddsa.B)

    @staticmethod
    def _ext(pt):
        return eddsa.from_affine(*pt)

    def is_on_curve(self, pt):
        if not (isinstance(pt, tuple) and len(pt) == 2 and all(isinstance(c, int) and not isinstance(c, bool)
                                                              for c in pt)):
            return False
        if not (0 <= pt[0] < eddsa.P and 0 <= pt[1] < eddsa.P):
            return False
        return eddsa.is_on_curve(self._ext(pt))

    def is_neutral(self, pt):
        return pt == (0, 1)

    def neutral(self):
        return (0, 1)

    def add(self, p1, p2):
        return eddsa.to_affine(eddsa.point_add(self._ext(p1), self._ext(p2)))

    def double(self, pt):
        return eddsa.to_affine(eddsa.point_double(self._ext(pt)))

    def neg(self, pt):
        return eddsa.to_affine(eddsa.point_neg(self._ext(pt)))

    def mult(self, k, pt):
        if k < 0:
            k, pt = -k, self.neg(pt)
        return eddsa.to_affine(eddsa.scalar_mult(k, self._ext(pt)))

    def equal(self, p1, p2):
        return p1 == p2

    def explain(self):
        return ["Addition unifiée (formules étendues de Hisil-Wong-Carter-Dawson) : valable pour tout couple de points, "
                "sans pente ni cas particulier ; neutre = (0, 1)",
                "Doublement : formules dédiées (dbl-2008-hwcd) ; aucun point à l'infini",
                "Opposé : -(x, y) = (-x, y) ; Multiplication : Double-and-Add en coordonnées étendues"]


def secp256k1_family():
    return WeierstrassFamily(ec.SECP256K1, base=ec.G, order=ec.N)


def custom_family(p, a, b):
    """Courbe personnalisée ; lève ``InvalidCurveError`` si p n'est pas premier ou si la courbe est singulière."""
    return WeierstrassFamily(ec.WeierstrassCurve(p, a, b, f"y² = x³ + {a}x + {b} mod {p}"))


def teaching_family():
    """Courbe pédagogique classique y² = x³ + 2x + 2 mod 17 : 19 points, G = (5, 1) d'ordre 19 (premier)."""
    fam = WeierstrassFamily(ec.WeierstrassCurve(17, 2, 2, "y² = x³ + 2x + 2 mod 17"), base=(5, 1), order=19)
    fam.group_multiple_label = "19·P = neutre (19 = ordre du groupe de la courbe)"
    return fam


class ToyEdwardsFamily:
    """
    Courbe jouet d'Edwards tordue -x² + y² = 1 + 2x²y² mod 29, B = (2, 22) d'ordre 7 : mêmes formules qu'Edwards25519 avec
    de petits nombres. ``crypto_layer.eddsa`` est propre à p = 2^255 - 19 ; l'addition affine est donc écrite ici.
    -1 est un carré et d = 2 n'en est pas un modulo 29 : l'addition est complète (dénominateurs jamais nuls).
    """
    family = "Edwards tordue"
    name = demos.TOY_EDWARDS_NAME
    modulus, d, base, order = 29, 2, (2, 22), 7

    def is_neutral(self, pt):
        return pt == (0, 1)

    def neutral(self):
        return (0, 1)

    def add(self, p1, p2):
        (x1, y1), (x2, y2), p = p1, p2, self.modulus
        t = self.d * x1 * x2 * y1 * y2
        return mod_div(x1 * y2 + y1 * x2, 1 + t, p), mod_div(y1 * y2 + x1 * x2, 1 - t, p)

    def mult(self, k, pt):
        acc = self.neutral()
        for _ in range(k % self.order):                # additions successives : ordre 7
            acc = self.add(acc, pt)
        return acc

    def equal(self, p1, p2):
        return p1 == p2


# --- Calcul : toutes les opérations applicables ------------------------------------------------------------------------

def point_order(fam, pt, limit=ORDER_SEARCH_MAX_P):
    """Ordre de ``pt`` par énumération (petites courbes seulement) ; None si le calcul n'est pas raisonnable."""
    if fam.modulus > limit or not fam.is_on_curve(pt):
        return None
    if fam.is_neutral(pt):
        return 1
    acc, n = pt, 1
    while not fam.is_neutral(acc):
        acc = fam.add(acc, pt)
        n += 1
        if n > 2 * fam.modulus + 2:
            return None
    return n


def _entry(label, status, value=None, note=""):
    return {"label": label, "status": status, "value": value, "note": note}


def compute_operations(fam, p_pt, q_pt=None, k=None):
    """
    Exécute toutes les opérations applicables et retourne {"operations": [...], "checks": [...], "info": [...]}.
    Chaque opération : label, status ("ok" | "impossible"), value, note. Un point (None pour Weierstrass signifie O).
    Les points sont donnés tels que saisis ; ``q_pt`` / ``k`` valent le marqueur ``MISSING`` s'ils sont absents.
    """
    ops, checks, info = [], [], []
    given = {"P": p_pt, "Q": q_pt}
    valid = {}
    for name, pt in given.items():
        if pt is MISSING:
            ops.append(_entry(f"Appartenance de {name}", "impossible", note=f"point {name} non fourni"))
            continue
        ok = fam.is_on_curve(pt)
        valid[name] = ok
        ops.append(_entry(f"Appartenance de {name}", "ok", ok,
                          "le point vérifie l'équation de la courbe" if ok else
                          "le point NE vérifie PAS l'équation (ou ses coordonnées sont hors de [0, p-1])"))

    def need(*names):
        return [n for n in names if not valid.get(n)]

    # Addition
    missing = need("P", "Q")
    if missing:
        ops.append(_entry("Addition P + Q", "impossible", note=_why(missing, given)))
    else:
        ops.append(_entry("Addition P + Q", "ok", fam.add(p_pt, q_pt),
                          "P = Q : l'addition est calculée comme un doublement" if fam.equal(p_pt, q_pt) else ""))
    # Doublement, opposé : pour P et Q
    for name in ("P", "Q"):
        pt = given[name]
        if need(name):
            ops.append(_entry(f"Doublement 2{name}", "impossible", note=_why([name], given)))
            ops.append(_entry(f"Opposé -{name}", "impossible", note=_why([name], given)))
            continue
        ops.append(_entry(f"Doublement 2{name}", "ok", fam.double(pt),
                          f"2{name} = {fam.neutral_name} : {name} est d'ordre 2" if fam.is_neutral(fam.double(pt))
                          and not fam.is_neutral(pt) else ""))
        ops.append(_entry(f"Opposé -{name}", "ok", fam.neg(pt)))
    # Multiplication scalaire
    if need("P"):
        ops.append(_entry("Multiplication scalaire k·P", "impossible", note=_why(["P"], given)))
    elif k is MISSING:
        ops.append(_entry("Multiplication scalaire k·P", "impossible", note="scalaire k non fourni"))
    else:
        ops.append(_entry("Multiplication scalaire k·P", "ok", fam.mult(k, p_pt),
                          f"k = {k}" + ("  (k = 0 donne le neutre)" if k == 0 else "")))

    # Vérifications croisées (propriétés mathématiques)
    if not need("P"):
        checks.append(("P + (-P) = neutre", fam.is_neutral(fam.add(p_pt, fam.neg(p_pt)))))
        checks.append(("2P = P + P", fam.equal(fam.double(p_pt), fam.add(p_pt, p_pt))))
        checks.append(("2P = 2·P (multiplication scalaire)", fam.equal(fam.double(p_pt), fam.mult(2, p_pt))))
        if k is not MISSING:
            kp = fam.mult(k, p_pt)
            checks.append(("(k+1)·P = k·P + P", fam.equal(fam.mult(k + 1, p_pt), fam.add(kp, p_pt))))
            checks.append(("(-k)·P = -(k·P)", fam.equal(fam.mult(-k, p_pt), fam.neg(kp))))
        if fam.group_multiple is not None:
            checks.append((fam.group_multiple_label, fam.is_neutral(fam.mult(fam.group_multiple, p_pt))))
        if not need("Q"):
            checks.append(("P + Q = Q + P", fam.equal(fam.add(p_pt, q_pt), fam.add(q_pt, p_pt))))
        order = point_order(fam, p_pt)
        if order is not None:
            info.append(f"Ordre du point P (énumération) : {order}")
            if k is not MISSING:
                info.append(f"k mod ordre = {k % order} : k·P = {(k % order)}·P")
    return {"operations": ops, "checks": checks, "info": info}


class _Missing:
    def __repr__(self):
        return "MISSING"


MISSING = _Missing()


def _why(names, given):
    reasons = []
    for n in names:
        reasons.append(f"point {n} non fourni" if given[n] is MISSING else f"le point {n} n'appartient pas à la courbe")
    return " ; ".join(reasons)


# --- Affichage et saisie ----------------------------------------------------------------------------------------------
# Présentation volontairement COURTE : données saisies puis résultats finaux (coordonnées en DÉCIMAL). Aucune formule,
# aucune étape intermédiaire. Les calculs (compute_operations) sont inchangés.

RESULT_WIDTH = 24                                  # largeur de la colonne des libellés
FEMININE_OPERATIONS = ("Addition", "Doublement", "Multiplication")      # « NON EFFECTUÉE » / « NON EFFECTUÉ » (Opposé)


def format_point(fam, pt):
    """Point en décimal ; point à l'infini (Weierstrass) et élément neutre (Edwards) nommés explicitement."""
    if pt is MISSING:
        return "—"
    if fam.family == "Weierstrass" and pt is ec.INFINITY:
        return "O (point à l'infini)"
    if fam.family != "Weierstrass" and fam.is_neutral(pt):
        return "(0, 1) (élément neutre)"
    return f"({pt[0]}, {pt[1]})"


def _display_label(label, k):
    """« Multiplication scalaire k·P » devient « Multiplication 8P » (k connu) pour s'aligner sur la présentation."""
    if label.startswith("Multiplication"):
        if k is MISSING:
            return "Multiplication kP"
        return f"Multiplication {k}P" if k >= 0 else f"Multiplication ({k})P"
    return label


def result_lines(fam, result, k=MISSING, notes=()):
    """Lignes de la section RÉSULTATS (testable sans console)."""
    lines = []
    for op in result["operations"]:
        label = _display_label(op["label"], k)
        if op["status"] == "impossible":
            if op["label"].startswith("Appartenance"):
                text = "NON FOURNI" if "non fourni" in op["note"] else "NON"
            else:
                text = "NON EFFECTUÉE" if label.startswith(FEMININE_OPERATIONS) else "NON EFFECTUÉ"
        elif op["label"].startswith("Appartenance"):
            text = "OUI" if op["value"] else "NON"
        else:
            text = format_point(fam, op["value"])
        lines.append(f"{label:<{RESULT_WIDTH}}: {text}")
    # lignes vides entre groupes : appartenance | opérations sur P et Q | multiplication (comme la présentation demandée)
    grouped = lines[:2] + [""] + lines[2:7] + [""] + lines[7:]
    return grouped


def remark_lines(result, extra=()):
    """Remarques brèves, une par cause (point hors courbe, donnée non fournie), sans doublon."""
    out = []
    for op in result["operations"]:
        if op["label"].startswith("Appartenance"):
            name = op["label"][-1]
            if op["status"] == "impossible":
                out.append(f"Point {name} non fourni.")
            elif not op["value"]:
                out.append(f"Le point {name} n'appartient pas à la courbe.")
        elif op["label"].startswith("Multiplication") and op["note"] == "scalaire k non fourni":
            out.append("Scalaire k non fourni.")
    return out + list(extra)


def show_results(console, fam, result, k=MISSING, notes=()):
    c = console
    c.say("\n---------------- RÉSULTATS ----------------\n")
    for line in result_lines(fam, result, k):
        c.say(line)
    checks = result["checks"]
    if checks:
        failed = [label for label, ok in checks if not ok]
        c.say(f"\n{'Vérifications':<{RESULT_WIDTH}}: {len(checks) - len(failed)}/{len(checks)} réussies")
        for label in failed:
            c.say(f"  ÉCHEC : {label}")
    for line in result["info"][:1]:                     # « Ordre du point P (énumération) : 5 »
        c.say(f"{'Ordre de P':<{RESULT_WIDTH}}: {line.rsplit(': ', 1)[1]}")
    remarks = remark_lines(result, notes)
    if remarks:
        c.say("")
        for r in remarks:
            c.say(f"Remarque : {r}")
    c.say("\n--------------------------------------------")


def _ask_curve(c):
    """Deux courbes seulement : celles des algorithmes du projet (ECDSA et EdDSA)."""
    c.say("Courbes : 1 = secp256k1 (ECDSA), 2 = Ed25519 (EdDSA)")
    return secp256k1_family() if c.ask_int("Courbe", 1, 2, default=1) == 1 else EdwardsFamily()


def _ask_scalar(c, prompt, default=None):
    """Scalaire entier (décimal ou 0x…, négatif accepté), redemandé si invalide ; Entrée seule = ``default`` s'il existe."""
    while True:
        raw = c.ask(prompt)
        if raw == "" and default is not None:
            return default
        try:
            return parse_int(raw, "scalaire")
        except ParseError as exc:
            c.error(str(exc))


def curve_parameters(fam):
    """Paramètres de la courbe (affichés après le choix) : équation, p, a et b (ou d), point de base G, ordre n."""
    h = lambda v: f"0x{v:0{(fam.modulus.bit_length() + 3) // 4}x}"
    lines = [f"Équation : {fam.equation}", f"  p = {h(fam.modulus)}"]
    if fam.family == "Weierstrass":
        lines += [f"  a = {fam.curve.a}", f"  b = {fam.curve.b}"]
    else:
        lines += [f"  a = -1", f"  d = {h(eddsa.D)}"]
    if fam.base is not None:
        lines += [f"  G (point de base) : x = {h(fam.base[0])}", f"                      y = {h(fam.base[1])}",
                  f"  n (ordre de G)    = {h(fam.order)}"]
    return lines


def _ask_point(c, fam, name, index):
    """Construit le point ``name`` = k·G à partir du seul scalaire k (aucune coordonnée). Retourne (point, k)."""
    k = _ask_scalar(c, f"Entrez k{index} ({name} = k{index}·G) : ")
    return fam.mult(k % fam.order, fam.base), k


def _show_lesson(c, lesson):
    c.say("\n" + "\n".join(lesson["lines"]))


CURVE_ACTIONS = ["Vérifier l'appartenance d'un point à la courbe", "Addition de deux points P + Q",
                 "Doublement d'un point P", "Calcul du point opposé de P", "Multiplication scalaire kP",
                 "Toutes les opérations en une fois (résumé)", "Changer de courbe",
                 "Démo : k·G par Double-and-Add (deux courbes)"]
ACTION_ADD, ACTION_ALL, ACTION_CHANGE_CURVE, ACTION_DEMO_MULT = 2, 6, 7, 8


def run_curve_action(c, fam, choice):
    """Exécute l'opération ``choice`` (1, 3, 4 ou 5) : scalaires, calcul, affichage et vérification. Retourne la leçon."""
    p_pt, k1 = _ask_point(c, fam, "P", 1)
    if choice == 1:
        lesson = lessons.lesson_membership(fam, p_pt)
    elif choice == 3:
        lesson = lessons.lesson_doubling(fam, p_pt, k1)
    elif choice == 4:
        lesson = lessons.lesson_negation(fam, p_pt, k1)
    else:
        lesson = lessons.lesson_scalar(fam, p_pt, _ask_scalar(c, "Entrez k (calcul de k·P) : "), k1)
    _show_lesson(c, lesson)
    return lesson


def all_operations(c, fam):
    """Mode « toutes les opérations » : P = k1·G, Q = k2·G et k ; résumé et vérifications croisées."""
    p_pt, _ = _ask_point(c, fam, "P", 1)
    q_pt, _ = _ask_point(c, fam, "Q", 2)
    k = _ask_scalar(c, "Entrez k (calcul de k·P) : ")
    show_results(c, fam, compute_operations(fam, p_pt, q_pt, k), k)


def _ask_demo_curve(c):
    c.say("\nCourbes : 1 = pédagogique (y² = x³ + 2x + 2 mod 17), 2 = secp256k1")
    return teaching_family() if c.ask_int("Courbe de la démo", 1, 2, default=1) == 1 else secp256k1_family()


def run_scalar_demo(c):
    """k·G par Double-and-Add ; la courbe est choisie ici (indépendante de celle du menu). Retourne la démo."""
    demo = demos.demo_scalar_mult(_ask_demo_curve(c), _ask_scalar(c, "Entrez k : "))
    _show_lesson(c, demo)
    return demo


def run_addition(c):
    """Addition P + Q : choix ECDSA / EdDSA, puis courbe jouet détaillée ou vraie courbe, puis k1 et k2."""
    c.say("\n" + demos.heading("Addition de deux points P + Q"))
    c.say("  1. ECDSA (courbe de Weierstrass)\n  2. EdDSA (courbe d'Edwards)")
    ecdsa = c.ask_int("Choisissez l'algorithme", 1, 2, default=1) == 1
    toy, real = ("y² = x³ + 2x + 2 (mod 17)", "secp256k1") if ecdsa else (demos.TOY_EDWARDS_NAME, "Edwards25519")
    c.say("\n" + demos.heading("Addition de deux points sur une courbe elliptique"))
    c.say(f"  1. Courbe jouet {toy} : calculs détaillés étape par étape\n"
          f"  2. Vraie courbe {real} : nombres de 256 bits")
    if c.ask_int("Choisissez le mode", 1, 2, default=1) == 1:
        fam = teaching_family() if ecdsa else ToyEdwardsFamily()
    else:
        fam = secp256k1_family() if ecdsa else EdwardsFamily()
    c.say("\n" + "\n".join(demos.addition_intro(fam)))
    base = demos.base_letter(fam)
    k1 = _ask_scalar(c, f"Premier point P = k·{base}, entrez k [2] : ", default=2)
    k2 = _ask_scalar(c, f"Deuxième point Q = k·{base}, entrez k [3] : ", default=3)
    demo = demos.demo_addition(fam, k1, k2)
    _show_lesson(c, demo)
    return demo


def mode_curves(app):
    """Opérations sur les courbes elliptiques : choix de la courbe puis menu des opérations (une à la fois)."""
    c = app.console
    c.title("OPÉRATIONS SUR LES COURBES ELLIPTIQUES")
    fam = _ask_curve(c)
    shown = None
    while fam is not None:
        if shown is not fam:                    # paramètres affichés une fois par courbe choisie
            c.say(f"\nCourbe : {fam.name}")
            for line in curve_parameters(fam):
                c.say(line)
            shown = fam
        choice = c.menu("OPÉRATIONS SUR LA COURBE", CURVE_ACTIONS)
        if choice == 0:
            return
        if choice == ACTION_CHANGE_CURVE:
            fam = _ask_curve(c) or fam
            continue
        if choice == ACTION_ALL:
            all_operations(c, fam)
        elif choice == ACTION_ADD:
            run_addition(c)
        elif choice == ACTION_DEMO_MULT:
            run_scalar_demo(c)
        else:
            run_curve_action(c, fam, choice)
        c.pause()
