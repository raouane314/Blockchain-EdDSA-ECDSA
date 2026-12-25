"""
Affichage pédagogique des opérations sur les courbes elliptiques (une opération à la fois).

Deux présentations :
  * petites courbes (p < 2^64) : étapes détaillées en DÉCIMAL (pente λ, x3, y3), calculées dynamiquement à partir des
    valeurs saisies, puis vérification ;
  * grandes courbes (secp256k1, Ed25519, Weierstrass à grand module) : coordonnées COMPLÈTES en hexadécimal, résultats
    finaux et vérification mathématique (P + Q = (k1 + k2).G, 2P = P + P, ...).

Aucune formule n'est réécrite pour obtenir les RÉSULTATS : ils viennent des familles de ``curve_modes`` (donc de
``crypto_layer.elliptic_curve`` et ``crypto_layer.eddsa``). Les étapes détaillées d'une petite courbe de Weierstrass
(pente, x3, y3) sont recalculées avec ``crypto_layer.modular_arithmetic`` puis COMPARÉES au résultat de la bibliothèque :
« CORRECT » n'est affiché que si ces contrôles ont réellement réussi. Ed25519 n'utilise jamais les formules de Weierstrass.

Chaque fonction ``lesson_*`` retourne ``{"lines": [...], "performed": bool, "ok": bool | None, "result": point}``.
"""

from crypto_layer import eddsa
from crypto_layer import elliptic_curve as ec
from crypto_layer import modular_arithmetic as ma

SMALL_LIMIT = 1 << 64                 # module inférieur : détail décimal ; sinon hexadécimal complet
MAX_DETAILED_BITS = 24                # multiplication scalaire : étapes détaillées jusqu'à cette taille de k
REFERENCE_ORDER_LIMIT = 50_000        # réduction de k modulo l'ordre par énumération (petites courbes)


def is_small(fam):
    return fam.modulus < SMALL_LIMIT


def is_weierstrass(fam):
    return fam.family == "Weierstrass"


# --- Formatage --------------------------------------------------------------------------------------------------------

def _hex_width(fam):
    return (fam.modulus.bit_length() + 3) // 4


def num(fam, value):
    """Entier : décimal (petite courbe) ou hexadécimal complet « 0x… » (grande courbe) ; jamais tronqué."""
    if is_small(fam):
        return str(value)
    sign = "-" if value < 0 else ""
    return f"{sign}0x{abs(value):0{_hex_width(fam)}x}"


def scalar_text(k):
    """Scalaire : décimal s'il est petit, hexadécimal complet sinon (jamais tronqué)."""
    return str(k) if abs(k) < (1 << 64) else (f"-0x{-k:x}" if k < 0 else f"0x{k:x}")


def point_inline(fam, pt):
    if is_weierstrass(fam) and pt is ec.INFINITY:
        return "O (point à l'infini)"
    if not is_weierstrass(fam) and fam.is_neutral(pt):
        return "(0, 1) (élément neutre)"
    return f"({pt[0]}, {pt[1]})"


def point_block(fam, name, pt):
    """Bloc « P : / x = … / y = … » (grande courbe) ; coordonnées complètes."""
    if is_weierstrass(fam) and pt is ec.INFINITY:
        return [f"{name} :", "  O (point à l'infini)"]
    suffix = "  (élément neutre)" if not is_weierstrass(fam) and fam.is_neutral(pt) else ""
    return [f"{name} :", f"  x = {num(fam, pt[0])}", f"  y = {num(fam, pt[1])}{suffix}"]


def curve_label(fam):
    return fam.name.split(" ")[0].upper() if fam.name in ("secp256k1", "Ed25519") else "LA COURBE"


# --- Validation des points --------------------------------------------------------------------------------------------

def point_problem(fam, pt):
    """None si le point est utilisable ; sinon explication claire (coordonnées invalides, hors courbe)."""
    if is_weierstrass(fam) and pt is ec.INFINITY:
        return None
    if not (isinstance(pt, tuple) and len(pt) == 2 and all(isinstance(c, int) and not isinstance(c, bool) for c in pt)):
        return "coordonnées invalides (deux entiers x et y sont attendus)"
    if not (0 <= pt[0] < fam.modulus and 0 <= pt[1] < fam.modulus):
        return f"coordonnées hors de l'intervalle [0, p-1] (p = {fam.modulus})"
    if not fam.is_on_curve(pt):
        return "le point n'appartient pas à la courbe (l'équation n'est pas vérifiée)"
    return None


def _refused(title, problems, extra=()):
    lines = [title, ""] + [f"Opération NON EFFECTUÉE : {p}" for p in problems]
    lines += list(extra)
    return {"lines": lines, "performed": False, "ok": None, "result": None}


def _verdict(ok):
    return "CORRECT" if ok else "ÉCHEC"


def _result(lines, ok, result):
    return {"lines": lines, "performed": True, "ok": ok, "result": result}


# --- Références indépendantes ------------------------------------------------------------------------------------------

def reference_mult(fam, k, pt):
    """k·P par une méthode de RÉFÉRENCE différente de ``fam.mult`` : Double-and-Add en coordonnées affines
    (Weierstrass : ``scalar_mult_affine`` ; Edwards : ``eddsa.base_mult`` si P = B, sinon additions successives)."""
    if is_weierstrass(fam):
        return fam.curve.scalar_mult_affine(k, pt)
    if k < 0:
        return reference_mult(fam, -k, fam.neg(pt))
    if pt == fam.base:
        return eddsa.to_affine(eddsa.base_mult(k % (eddsa.COFACTOR * eddsa.L)))
    acc = fam.neutral()                     # Edwards : Double-and-Add « du poids fort au poids faible » (autre ordre)
    for bit in bin(k)[2:] if k else "":
        acc = fam.double(acc)
        if bit == "1":
            acc = fam.add(acc, pt)
    return acc


def base_reference(fam, k):
    """k·G par la multiplication à base fixe (tables précalculées), indépendante de ``fam.mult`` ; None si pas de base."""
    if fam.base is None or fam.order is None:
        return None
    k %= fam.order
    if is_weierstrass(fam):
        return ec.INFINITY if k == 0 else fam.curve.base_mult(k, fam.base)
    return eddsa.to_affine(eddsa.base_mult(k))


def _mod_inverse_line(value, p):
    """(inverse, ligne) ; inverse None si inexistant (message explicite)."""
    try:
        return ma.mod_inv(value, p), None
    except ma.ModularInverseError:
        return None, f"inverse modulaire inexistant : {value} n'est pas inversible modulo {p}"


# --- Appartenance -----------------------------------------------------------------------------------------------------

def lesson_membership(fam, pt):
    title = "--- APPARTENANCE D'UN POINT À LA COURBE ---"
    lines = [title, "", f"Courbe : {fam.equation}", ""]
    problem = point_problem(fam, pt)
    if is_weierstrass(fam) and pt is ec.INFINITY:
        lines += ["P = O (point à l'infini) : élément neutre, il appartient au groupe de la courbe.", "",
                  "Résultat : P APPARTIENT à la courbe (point à l'infini)"]
        return _result(lines, True, True)
    lines += point_block(fam, "P", pt) if not is_small(fam) else [f"P = {pt}"]
    shape_ok = isinstance(pt, tuple) and len(pt) == 2 and all(isinstance(c, int) for c in pt) \
        and 0 <= pt[0] < fam.modulus and 0 <= pt[1] < fam.modulus
    if not shape_ok:
        lines += ["", f"Résultat : P N'APPARTIENT PAS à la courbe ({problem})", "",
                  "Vérification : coordonnées rejetées avant tout calcul : CORRECT"]
        return _result(lines, True, False)
    p = fam.modulus
    x, y = pt
    if is_weierstrass(fam):
        left, right = y * y % p, (x ** 3 + fam.curve.a * x + fam.curve.b) % p
        eq = ("y² mod p", "x³ + a·x + b mod p")
    else:
        d = eddsa.D
        left, right = (-x * x + y * y) % p, (1 + d * x * x * y * y) % p
        eq = ("-x² + y² mod p", "1 + d·x²·y² mod p")
    lines.append("")
    lines += [f"  {eq[0]:<20}: {num(fam, left)}", f"  {eq[1]:<20}: {num(fam, right)}"]
    on = left == right
    lines += ["", "Résultat : P APPARTIENT à la courbe" if on else
              "Résultat : P N'APPARTIENT PAS à la courbe (les deux membres de l'équation sont différents)"]
    agree = on == fam.is_on_curve(pt)
    lines += ["", "Vérification :", f"  équation recalculée = test de la bibliothèque du projet : {_verdict(agree)}"]
    return _result(lines, agree, on)


# --- Addition ---------------------------------------------------------------------------------------------------------

def lesson_addition(fam, p_pt, q_pt, k1=None, k2=None):
    small = is_small(fam)
    title = "--- ADDITION DE DEUX POINTS ---" if small else f"--- ADDITION DE DEUX POINTS SUR {curve_label(fam)} ---"
    problems = [f"point {n} : {pr}" for n, pt in (("P", p_pt), ("Q", q_pt)) if (pr := point_problem(fam, pt))]
    if problems:
        return _refused(title, problems)
    result = fam.add(p_pt, q_pt)
    if small and is_weierstrass(fam):
        return _addition_small(fam, title, p_pt, q_pt, result)
    return _addition_big(fam, title, p_pt, q_pt, result, k1, k2)


def _addition_small(fam, title, P, Q, result):
    p = fam.modulus
    lines = [title, "", f"P = {point_inline(fam, P)}", f"Q = {point_inline(fam, Q)}", ""]
    steps_ok = True
    if P is ec.INFINITY or Q is ec.INFINITY:
        lines += ["Cas particulier : l'un des points est le point à l'infini O (élément neutre) : P + O = P."]
    elif P == Q:
        lines += ["Cas particulier : P = Q, l'addition est un DOUBLEMENT (formule de la tangente) :", ""]
        sub = _doubling_steps(fam, P)
        lines += sub["lines"]
        steps_ok = sub["ok"]
    elif P[0] == Q[0]:
        lines += ["Cas particulier : x1 = x2 et y1 ≠ y2 (donc y1 ≡ -y2) : P et Q sont opposés.",
                  f"  dénominateur : x2 - x1 = 0, inverse modulaire inexistant (0 n'est pas inversible modulo {p}).",
                  "  La droite (PQ) est verticale : P + Q = O (point à l'infini)."]
    else:
        x1, y1 = P
        x2, y2 = Q
        num_raw, den_raw = y2 - y1, x2 - x1
        n_, d_ = num_raw % p, den_raw % p
        inv, err = _mod_inverse_line(d_, p)
        lam = n_ * inv % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        lines += ["Étape 1 : pente λ", "", "  λ = (y2 - y1) / (x2 - x1) (mod p)", "",
                  f"  numérateur   : y2 - y1 = {y2} - {y1} = {num_raw} ≡ {n_} (mod {p})",
                  f"  dénominateur : x2 - x1 = {x2} - {x1} = {den_raw} ≡ {d_} (mod {p})",
                  f"  inverse      : {d_}^-1 = {inv} (mod {p})",
                  f"  λ            : {n_} × {inv} ≡ {lam} (mod {p})", "",
                  "Étape 2 : abscisse x3", "", "  x3 = λ² - x1 - x2 (mod p)",
                  f"  x3 = {lam}² - {x1} - {x2} ≡ {x3} (mod {p})", "",
                  "Étape 3 : ordonnée y3", "", "  y3 = λ(x1 - x3) - y1 (mod p)",
                  f"  y3 = {lam}({x1} - {x3}) - {y1} ≡ {y3} (mod {p})"]
        steps_ok = (x3, y3) == result
    lines += ["", "Résultat :", f"  P + Q = {point_inline(fam, result)}", ""]
    checks = [("le résultat appartient à la courbe (ou est le point à l'infini)", point_problem(fam, result) is None),
              ("(P + Q) - Q = P", fam.equal(fam.add(result, fam.neg(Q)), P)),
              ("P + Q = Q + P", fam.equal(fam.add(Q, P), result)),
              ("les étapes ci-dessus donnent le même résultat que la bibliothèque", steps_ok)]
    ok = all(v for _, v in checks)
    lines += ["Vérification :", f"  P + Q = {point_inline(fam, result)} : {_verdict(ok)}"]
    lines += [f"    - {label} : {'OUI' if v else 'NON'}" for label, v in checks]
    return _result(lines, ok, result)


def _addition_big(fam, title, P, Q, result, k1, k2):
    lines = [title, ""]
    if not is_weierstrass(fam):
        lines += ["Courbe d'Edwards tordue : addition unifiée d'Edwards (aucune formule de Weierstrass n'est utilisée).", ""]
    lines += [_origin(fam, "Premier point P", "k1", k1), _origin(fam, "Deuxième point Q", "k2", k2), ""]
    lines += point_block(fam, "P", P) + [""] + point_block(fam, "Q", Q) + [""] + point_block(fam, "P + Q", result) + [""]
    relations = [("P + Q = Q + P", fam.equal(fam.add(Q, P), result)),
                 ("(P + Q) - Q = P", fam.equal(fam.add(result, fam.neg(Q)), P)),
                 ("P + Q appartient à la courbe", point_problem(fam, result) is None)]
    shown = []
    if k1 is not None and k2 is not None and fam.base is not None:
        total = (k1 + k2) % fam.order
        expected = fam.mult(total, fam.base)
        shown.append(("P + Q = (k1 + k2).G", fam.equal(result, expected) and fam.equal(result, base_reference(fam, total))))
    else:
        shown += relations[:2]
    ok = all(v for _, v in shown) and all(v for _, v in relations)
    lines.append("Vérification :")
    lines += [f"  {label} : {_verdict(v)}" for label, v in shown]
    if not ok:
        lines += [f"  contrôle complémentaire « {label} » : {_verdict(v)}" for label, v in relations]
    return _result(lines, ok, result)


def _origin(fam, label, kname, k):
    if k is None:
        return f"{label} (coordonnées saisies)"
    return f"{label} = {kname}.G   avec {kname} = {scalar_text(k)}"


# --- Doublement -------------------------------------------------------------------------------------------------------

def _doubling_steps(fam, P):
    """Étapes décimales du doublement (Weierstrass, petite courbe) : {"lines", "ok", "result"}."""
    p, a = fam.modulus, fam.curve.a
    result = fam.double(P)
    if P is ec.INFINITY:
        return {"lines": ["P = O : 2O = O."], "ok": True, "result": result}
    x1, y1 = P
    if y1 == 0:
        return {"lines": ["Étape 1 : pente λ", "", "  λ = (3·x1² + a) / (2·y1) (mod p)", "",
                          f"  dénominateur : 2·y1 = 0, inverse modulaire inexistant (0 n'est pas inversible modulo {p}).",
                          "  La tangente en P est verticale (y1 = 0, P est d'ordre 2) : 2P = O (point à l'infini)."],
                "ok": result is ec.INFINITY, "result": result}
    n_raw, d_raw = 3 * x1 * x1 + a, 2 * y1
    n_, d_ = n_raw % p, d_raw % p
    inv, _ = _mod_inverse_line(d_, p)
    lam = n_ * inv % p
    x3 = (lam * lam - 2 * x1) % p
    y3 = (lam * (x1 - x3) - y1) % p
    lines = ["Étape 1 : pente λ", "", "  λ = (3·x1² + a) / (2·y1) (mod p)", "",
             f"  numérateur   : 3·x1² + a = 3·{x1}² + {a} = {n_raw} ≡ {n_} (mod {p})",
             f"  dénominateur : 2·y1 = 2·{y1} = {d_raw} ≡ {d_} (mod {p})",
             f"  inverse      : {d_}^-1 = {inv} (mod {p})",
             f"  λ            : {n_} × {inv} ≡ {lam} (mod {p})", "",
             "Étape 2 : abscisse x3", "", "  x3 = λ² - 2·x1 (mod p)",
             f"  x3 = {lam}² - 2·{x1} ≡ {x3} (mod {p})", "",
             "Étape 3 : ordonnée y3", "", "  y3 = λ(x1 - x3) - y1 (mod p)",
             f"  y3 = {lam}({x1} - {x3}) - {y1} ≡ {y3} (mod {p})"]
    return {"lines": lines, "ok": (x3, y3) == result, "result": result}


def lesson_doubling(fam, pt, k1=None):
    small = is_small(fam)
    title = "--- DOUBLEMENT D'UN POINT ---" if small else f"--- DOUBLEMENT D'UN POINT SUR {curve_label(fam)} ---"
    problem = point_problem(fam, pt)
    if problem:
        return _refused(title, [f"point P : {problem}"])
    result = fam.double(pt)
    if small and is_weierstrass(fam):
        lines = [title, "", f"P = {point_inline(fam, pt)}", ""]
        steps = _doubling_steps(fam, pt)
        lines += steps["lines"]
        lines += ["", "Résultat :", f"  2P = {point_inline(fam, result)}", ""]
        checks = [("2P = P + P", fam.equal(fam.add(pt, pt), result)),
                  ("2P = 2·P (multiplication scalaire)", fam.equal(fam.mult(2, pt), result)),
                  ("le résultat appartient à la courbe (ou est le point à l'infini)", point_problem(fam, result) is None),
                  ("les étapes ci-dessus donnent le même résultat que la bibliothèque", steps["ok"])]
        ok = all(v for _, v in checks)
        lines += ["Vérification :", f"  2P = P + P = {point_inline(fam, result)} : {_verdict(ok)}"]
        lines += [f"    - {label} : {'OUI' if v else 'NON'}" for label, v in checks]
        return _result(lines, ok, result)
    lines = [title, ""]
    if not is_weierstrass(fam):
        lines += ["Courbe d'Edwards tordue : doublement d'Edwards (aucune formule de Weierstrass n'est utilisée).", ""]
    lines += [_origin(fam, "Point P", "k1", k1), ""]
    lines += point_block(fam, "P", pt) + [""] + point_block(fam, "2P", result) + [""]
    relations = [("2P = P + P", fam.equal(fam.add(pt, pt), result)),
                 ("2P appartient à la courbe", point_problem(fam, result) is None)]
    shown = list(relations[:1])
    if k1 is not None and fam.base is not None:
        total = 2 * k1 % fam.order
        shown.append(("2P = (2·k1).G", fam.equal(result, fam.mult(total, fam.base)) and
                      fam.equal(result, base_reference(fam, total))))
    ok = all(v for _, v in shown + relations)
    lines.append("Vérification :")
    lines += [f"  {label} : {_verdict(v)}" for label, v in shown]
    if not ok:
        lines += [f"  contrôle « {label} » : {_verdict(v)}" for label, v in relations]
    return _result(lines, ok, result)


# --- Opposé -----------------------------------------------------------------------------------------------------------

def lesson_negation(fam, pt, k1=None):
    small = is_small(fam)
    title = "--- POINT OPPOSÉ ---" if small else f"--- POINT OPPOSÉ SUR {curve_label(fam)} ---"
    problem = point_problem(fam, pt)
    if problem:
        return _refused(title, [f"point P : {problem}"])
    result = fam.neg(pt)
    p = fam.modulus
    lines = [title, ""]
    if small:
        lines += [f"P = {point_inline(fam, pt)}", ""]
        if is_weierstrass(fam):
            if pt is ec.INFINITY:
                lines += ["-O = O : le point à l'infini est son propre opposé."]
            else:
                lines += ["  -P = (x, -y mod p)", f"  -y = -{pt[1]} ≡ {(-pt[1]) % p} (mod {p})"]
                if pt[1] == 0:
                    lines.append("  y = 0 : -y = y, donc -P = P (P est d'ordre 2).")
        else:
            lines += ["  -P = (-x mod p, y)  (courbe d'Edwards)", f"  -x = -{pt[0]} ≡ {(-pt[0]) % p} (mod {p})"]
        lines += ["", "Résultat :", f"  -P = {point_inline(fam, result)}", ""]
    else:
        if not is_weierstrass(fam):
            lines += ["Courbe d'Edwards tordue : l'opposé de (x, y) est (-x, y) (aucune formule de Weierstrass).", ""]
        lines += [_origin(fam, "Point P", "k1", k1), ""]
        lines += point_block(fam, "P", pt) + [""] + point_block(fam, "-P", result) + [""]
    relations = [("P + (-P) = neutre", fam.is_neutral(fam.add(pt, result))),
                 ("-P appartient à la courbe", point_problem(fam, result) is None),
                 ("-(-P) = P", fam.equal(fam.neg(result), pt))]
    shown = [relations[0]]
    if k1 is not None and fam.base is not None and not small:
        shown.append(("-P = (n - k1).G", fam.equal(result, fam.mult((-k1) % fam.order, fam.base))))
    ok = all(v for _, v in shown + relations)
    lines.append("Vérification :")
    lines += [f"  {label} : {_verdict(v)}" for label, v in shown]
    if small or not ok:
        lines += [f"    - {label} : {'OUI' if v else 'NON'}" for label, v in relations[1:]]
    return _result(lines, ok, result)


# --- Multiplication scalaire --------------------------------------------------------------------------------------------

def lesson_scalar(fam, pt, k, k1=None):
    small = is_small(fam)
    title = "--- MULTIPLICATION SCALAIRE ---" if small else f"--- MULTIPLICATION SCALAIRE SUR {curve_label(fam)} ---"
    problem = point_problem(fam, pt)
    if problem:
        return _refused(title, [f"point P : {problem}"])
    result = fam.mult(k, pt)
    lines = [title, ""]
    if small:
        lines += [f"P = {point_inline(fam, pt)}", f"k = {k}", ""]
    else:
        if not is_weierstrass(fam):
            lines += ["Courbe d'Edwards tordue : Double-and-Add d'Edwards (aucune formule de Weierstrass).", ""]
        lines += [_origin(fam, "Point P", "k1", k1), f"Scalaire k = {scalar_text(k)}", ""]
    notes = []
    if k == 0:
        notes.append("k = 0 : 0·P = neutre (point à l'infini pour Weierstrass).")
    if k < 0:
        notes.append(f"k < 0 : kP = (-k)·(-P) = -(|k|·P) ; on calcule |k|·P = {abs(k)}·P puis on prend l'opposé.")
    order = _small_order(fam, pt) if small else None
    if order and order > 0 and abs(k) >= order:
        notes.append(f"Ordre de P = {order} : k mod {order} = {k % order}, donc kP = {k % order}·P.")
    lines += [f"Remarque : {n}" for n in notes] + ([""] if notes else [])
    steps_ok = True
    if small and k != 0 and abs(k).bit_length() <= MAX_DETAILED_BITS:
        sub = _double_and_add_lines(fam, pt, abs(k) if k > 0 else abs(k), negate=k < 0)
        lines += sub["lines"] + [""]
        steps_ok = sub["ok"]
    lines += ["Résultat :"]
    if small:
        lines += [f"  {k}·P = {point_inline(fam, result)}", ""]
    else:
        lines += [f"  k·P :"] + ["  " + l for l in point_block(fam, "", result)[1:]] + [""]
    ref = reference_mult(fam, k, pt)
    relations = [("même résultat que la méthode de référence (Double-and-Add affine)", fam.equal(result, ref)),
                 ("le résultat appartient à la courbe (ou est le neutre)", point_problem(fam, result) is None),
                 ("les étapes détaillées donnent le même résultat", steps_ok)]
    if small and order:
        relations.append((f"somme de {k % order} additions successives de P", _repeated_addition(fam, pt, k % order, result)))
    shown = [("k·P = (méthode de référence)", relations[0][1])]
    if k1 is not None and fam.base is not None:
        total = (k * k1) % fam.order
        shown.append(("k·P = (k·k1).G", fam.equal(result, fam.mult(total, fam.base)) and
                      fam.equal(result, base_reference(fam, total))))
    ok = all(v for _, v in relations) and all(v for _, v in shown)
    lines.append("Vérification :")
    if small:
        lines.append(f"  {k}·P = {point_inline(fam, result)} : {_verdict(ok)}")
        lines += [f"    - {label} : {'OUI' if v else 'NON'}" for label, v in relations]
    else:
        lines += [f"  {label} : {_verdict(v)}" for label, v in shown]
        if not ok:
            lines += [f"  contrôle « {label} » : {_verdict(v)}" for label, v in relations]
    return _result(lines, ok, result)


def _small_order(fam, pt):
    from .curve_modes import point_order            # import tardif : curve_modes importe ce module
    return point_order(fam, pt, REFERENCE_ORDER_LIMIT) if point_problem(fam, pt) is None else None


def _repeated_addition(fam, pt, count, expected):
    acc = fam.neutral()
    for _ in range(count):
        acc = fam.add(acc, pt)
    return fam.equal(acc, expected)


def _double_and_add_lines(fam, pt, k, negate=False):
    """Double-and-Add du bit de poids fort au bit de poids faible, étape par étape (k > 0, petite taille)."""
    base = fam.neg(pt) if negate else pt
    bits = bin(k)[2:]
    lines = [f"Double-and-Add pour {'|k|' if negate else 'k'} = {k} (binaire {bits}){' sur -P' if negate else ''} :"]
    acc = base
    lines.append(f"  bit 1 (poids fort) : R = {'-P' if negate else 'P'} = {point_inline(fam, acc)}")
    for i, bit in enumerate(bits[1:], 2):
        acc = fam.double(acc)
        text = f"  bit {bit} : R ← 2R = {point_inline(fam, acc)}"
        if bit == "1":
            acc = fam.add(acc, base)
            text += f" ; R ← R + {'-P' if negate else 'P'} = {point_inline(fam, acc)}"
        lines.append(text)
    return {"lines": lines, "ok": fam.equal(acc, fam.mult(-k if negate else k, pt))}
