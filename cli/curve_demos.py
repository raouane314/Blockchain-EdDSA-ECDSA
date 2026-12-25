"""
Démonstrations où les points sont construits à partir de scalaires (jamais de coordonnées saisies) :

  * ``demo_addition(fam, k1, k2)``  : P = k1·G, Q = k2·G (B pour Edwards), puis P + Q, vérifié par (k1 + k2)·G ;
  * ``demo_scalar_mult(fam, k)``    : k·G par Double-and-Add (Weierstrass).

k·G est toujours sur la courbe : l'erreur « point hors courbe » est donc impossible. Courbes jouets : calcul détaillé en
trois étapes, avec les formules propres à la famille (corde / tangente pour Weierstrass, addition unifiée pour Edwards).
Vraies courbes (secp256k1, Edwards25519) : coordonnées complètes de P, Q et P + Q, en hexadécimal.

Fonctions sans console : elles retournent ``{"lines", "performed", "ok", "result"}`` comme ``curve_lessons``. Les étapes
affichées sont recalculées puis comparées au résultat de la famille de courbe.
"""

from crypto_layer import elliptic_curve as ec
from crypto_layer import modular_arithmetic as ma

from . import curve_lessons as lessons

TOY_EDWARDS_NAME = "-x² + y² = 1 + 2x²y² (mod 29)"


def heading(text):
    return f"--- {text} ".ljust(77, "-")


def _mod_text(fam):
    return f"(mod {fam.modulus})" if lessons.is_small(fam) else "(mod p)"


def _same_point(fam, k, point):
    """``point`` = k·G, contrôlé par la multiplication scalaire et, si elle existe, par la table de base du projet."""
    if not fam.equal(point, fam.mult(k, fam.base)):
        return False
    return fam.name == TOY_EDWARDS_NAME or fam.equal(point, lessons.base_reference(fam, k))


# --- Démo 1 : addition ------------------------------------------------------------------------------------------------

def addition_steps(fam, P, Q):
    """Étapes chiffrées de P + Q (Weierstrass : corde ou tangente). Retourne (lignes, point obtenu)."""
    p, a = fam.modulus, fam.curve.a
    n = lambda value: lessons.num(fam, value)
    mod = _mod_text(fam)
    if P is ec.INFINITY:
        return ["Cas particulier : P = O est l'élément neutre, donc P + Q = O + Q = Q."], Q
    if Q is ec.INFINITY:
        return ["Cas particulier : Q = O est l'élément neutre, donc P + Q = P + O = P."], P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return ["Cas particulier : Q = -P (même abscisse, ordonnées opposées modulo p).",
                "La droite (PQ) est verticale : elle ne recoupe la courbe en aucun autre point, donc P + (-P) = O."], ec.INFINITY

    if P == Q:
        top, bottom = 3 * x1 * x1 + a, 2 * y1
        lines = ["Étape 1 : pente λ (doublement, P = Q)",
                 "  λ = (3·x₁² + a) / (2·y₁) = (3·x₁² + a) · (2·y₁)⁻¹ (mod p)"]
        top_text, bottom_text = f"3·{n(x1)}² + {a}", f"2·{n(y1)}"
        x_formula, x_text = "λ² - 2·x₁", f"2·{n(x1)}"
    else:
        top, bottom = y2 - y1, x2 - x1
        lines = ["Étape 1 : pente λ",
                 "  λ = (y₂ - y₁) / (x₂ - x₁) = (y₂ - y₁) · (x₂ - x₁)⁻¹ (mod p)"]
        top_text, bottom_text = f"{n(y2)} - {n(y1)}", f"{n(x2)} - {n(x1)}"
        x_formula, x_text = "λ² - x₁ - x₂", f"{n(x1)} - {n(x2)}"
    num, den = top % p, bottom % p
    inverse = ma.mod_inv(den, p)
    lam = num * inverse % p
    x_raw = lam * lam - x1 - x2
    x3 = x_raw % p
    diff = x1 - x3
    y_raw = lam * diff - y1
    y3 = y_raw % p
    diff_text = f"({n(diff)})" if diff < 0 else n(diff)
    lines += [f"  numérateur   : {top_text} = {n(top)} ≡ {n(num)} {mod}",
              f"  dénominateur : {bottom_text} = {n(bottom)} ≡ {n(den)} {mod}",
              f"  inverse      : {n(den)}⁻¹ ≡ {n(inverse)} {mod}, car {n(den)}·{n(inverse)} = {n(den * inverse)} ≡ 1 {mod}",
              f"  λ = {n(num)}·{n(inverse)} = {n(num * inverse)} ≡ {n(lam)} {mod}", "",
              "Étape 2 : abscisse x₃",
              f"  x₃ = {x_formula} (mod p)",
              f"  x₃ = {n(lam)}² - {x_text} = {n(x_raw)} ≡ {n(x3)} {mod}", "",
              "Étape 3 : ordonnée y₃",
              "  y₃ = λ(x₁ - x₃) - y₁ (mod p)",
              f"  y₃ = {n(lam)}·({n(x1)} - {n(x3)}) - {n(y1)} = {n(lam)}·{diff_text} - {n(y1)} = {n(y_raw)} ≡ {n(y3)} {mod}"]
    return lines, (x3, y3)


def edwards_addition_steps(fam, P, Q):
    """Étapes chiffrées de P + Q (Edwards tordue, a = -1) : une seule formule pour tous les cas. (lignes, point obtenu)."""
    p, d = fam.modulus, fam.d
    n = lambda value: lessons.num(fam, value)
    mod = _mod_text(fam)
    (x1, y1), (x2, y2) = P, Q
    t_raw = d * x1 * x2 * y1 * y2
    t = t_raw % p

    def quotient(name, top_text, top, bottom_text, bottom):
        num, den = top % p, bottom % p
        inverse = ma.mod_inv(den, p)                   # existe toujours : d n'est pas un carré, l'addition est complète
        value = num * inverse % p
        return value, [f"  numérateur   : {top_text} = {n(top)} ≡ {n(num)} {mod}",
                       f"  dénominateur : {bottom_text} = {n(bottom)} ≡ {n(den)} {mod}",
                       f"  inverse      : {n(den)}⁻¹ ≡ {n(inverse)} {mod}, car {n(den)}·{n(inverse)} = "
                       f"{n(den * inverse)} ≡ 1 {mod}",
                       f"  {name} = {n(num)}·{n(inverse)} = {n(num * inverse)} ≡ {n(value)} {mod}"]

    x3, x_lines = quotient("x₃", f"{n(x1)}·{n(y2)} + {n(y1)}·{n(x2)}", x1 * y2 + y1 * x2, f"1 + {n(t)}", 1 + t)
    y3, y_lines = quotient("y₃", f"{n(y1)}·{n(y2)} + {n(x1)}·{n(x2)}", y1 * y2 + x1 * x2, f"1 - {n(t)}", 1 - t)
    lines = ["Étape 1 : terme commun aux deux dénominateurs",
             "  t = d·x₁·x₂·y₁·y₂ (mod p)",
             f"  t = {n(d)}·{n(x1)}·{n(x2)}·{n(y1)}·{n(y2)} = {n(t_raw)} ≡ {n(t)} {mod}", "",
             "Étape 2 : abscisse x₃",
             "  x₃ = (x₁y₂ + y₁x₂) / (1 + t) = (x₁y₂ + y₁x₂) · (1 + t)⁻¹ (mod p)", *x_lines, "",
             "Étape 3 : ordonnée y₃",
             "  y₃ = (y₁y₂ - a·x₁x₂) / (1 - t), avec a = -1 :",
             "  y₃ = (y₁y₂ + x₁x₂) · (1 - t)⁻¹ (mod p)", *y_lines]
    return lines, (x3, y3)


def _case_line(fam, P, Q):
    """Phrase « Cas : … » ; None si les étapes de Weierstrass expliquent déjà le cas particulier."""
    weierstrass = lessons.is_weierstrass(fam)
    special = fam.is_neutral(P) or fam.is_neutral(Q) or fam.is_neutral(fam.add(P, Q))
    if special and weierstrass:
        return None
    if fam.is_neutral(P) or fam.is_neutral(Q):
        return "Cas : l'un des points est l'élément neutre (0, 1) ; la même formule s'applique."
    if special:
        return "Cas : Q = -P, points opposés ; la même formule donne l'élément neutre (0, 1)."
    if fam.equal(P, Q):
        return "Cas : doublement (P = Q)." if weierstrass else "Cas : doublement (P = Q) ; la même formule s'applique."
    return "Cas : addition de deux points distincts."


def addition_intro(fam):
    """Titre et paramètres, affichés avant la saisie de k1 et k2."""
    if not lessons.is_small(fam):
        return [heading(f"Addition de deux points sur {'secp256k1' if lessons.is_weierstrass(fam) else 'Edwards25519'}")]
    if lessons.is_weierstrass(fam):
        params = f"a = {fam.curve.a}, b = {fam.curve.b}, G = {fam.base}, ordre de G : n = {fam.order}"
        name = "y² = x³ + 2x + 2 (mod 17)"
    else:
        params = f"a = -1, d = {fam.d}, B = {fam.base}, ordre de B : L = {fam.order}"
        name = fam.name
    return [heading(f"Courbe jouet {name}"), f"Paramètres : p = {fam.modulus}, {params}",
            "Pour un doublement, entrez deux fois le même k."]


def base_letter(fam):
    return "G" if lessons.is_weierstrass(fam) else "B"


def _hex_block(fam, title, pt):
    """Point d'une vraie courbe : coordonnées complètes, 64 chiffres hexadécimaux."""
    if fam.is_neutral(pt):
        return [f"{title} : {lessons.point_inline(fam, pt)}"]
    return [f"{title} :", f"    x = {pt[0]:064x}", f"    y = {pt[1]:064x}"]


def demo_addition(fam, k1, k2):
    """P + Q avec P = k1·G et Q = k2·G : étapes sur une courbe jouet, coordonnées sur une vraie courbe."""
    P, Q = fam.mult(k1, fam.base), fam.mult(k2, fam.base)
    result = fam.add(P, Q)
    ok = _same_point(fam, k1 + k2, result)
    text, base = lessons.scalar_text, base_letter(fam)
    if lessons.is_small(fam):
        steps, computed = (addition_steps if lessons.is_weierstrass(fam) else edwards_addition_steps)(fam, P, Q)
        ok = ok and fam.equal(computed, result)
        show = lambda pt: lessons.point_inline(fam, pt)
        case = _case_line(fam, P, Q)
        lines = [f"P = {text(k1)}·{base} = {show(P)}", f"Q = {text(k2)}·{base} = {show(Q)}", ""]
        lines += [case, ""] if case else []
        lines += steps + ["", f"Résultat : P + Q = {show(result)}"]
    else:
        lines = _hex_block(fam, f"P = {text(k1)}·{base}", P) + _hex_block(fam, f"Q = {text(k2)}·{base}", Q)
        lines += _hex_block(fam, "P + Q", result)
    lines.append(f"Vérification P + Q = {text(k1 + k2)}·{base} : {'correct' if ok else 'INCORRECT'}")
    return {"lines": lines, "performed": True, "ok": ok, "result": result}


# --- Démo 2 : k·G par Double-and-Add ----------------------------------------------------------------------------------

def double_and_add(fam, k):
    """
    k·G (k >= 0), du bit de poids fort au bit de poids faible. Le premier bit (toujours 1) initialise R = G : il ne coûte
    aucune opération. Retourne {"result", "doublings", "additions", "steps"} ; chaque étape = (bit, R doublé, R + G ou
    None si le bit vaut 0) ; pour le premier bit, « R doublé » vaut None.
    """
    if k < 0:
        raise ValueError("k doit être positif ou nul")
    if k == 0:
        return {"result": fam.neutral(), "doublings": 0, "additions": 0, "steps": []}
    current, doublings, additions = fam.base, 0, 0
    steps = [("1", None, current)]
    for bit in bin(k)[3:]:
        current = doubled = fam.double(current)
        doublings += 1
        added = None
        if bit == "1":
            current = added = fam.add(current, fam.base)
            additions += 1
        steps.append((bit, doubled, added))
    return {"result": current, "doublings": doublings, "additions": additions, "steps": steps}


def _step_lines(fam, steps):
    show = lambda pt: lessons.point_inline(fam, pt)
    lines, prefix = [], 0
    for i, (bit, doubled, added) in enumerate(steps, 1):
        before, prefix = prefix, 2 * prefix + int(bit)
        if doubled is None:
            lines.append(f"  bit {i} = {bit} : départ          R = G = {show(added)}")
            continue
        lines.append(f"  bit {i} = {bit} : doublement      R = 2·({before}·G) = {2 * before}·G = {show(doubled)}")
        if added is not None or bit == "1":
            lines.append(" " * len(f"  bit {i} = {bit} : ") + f"addition de G   R = {2 * before}·G + G = {prefix}·G = {show(added)}")
    return lines


def demo_scalar_mult(fam, k):
    """k·G par Double-and-Add : étapes sur la petite courbe, résultat et nombre d'opérations sur secp256k1."""
    small = lessons.is_small(fam)
    # k négatif, ou beaucoup plus long que l'ordre n : on calcule (k mod n)·G, qui est le même point car n·G = O
    reduce = k < 0 or k.bit_length() > max(lessons.MAX_DETAILED_BITS, fam.order.bit_length())
    used = k % fam.order if reduce else k
    run = double_and_add(fam, used)
    result = run["result"]
    ok = _same_point(fam, k, result)
    text = lessons.scalar_text
    lines = ["--- DÉMO : MULTIPLICATION SCALAIRE k·G (DOUBLE-AND-ADD) ---", "", f"Courbe : {fam.name}"]
    if small:
        lines.append(f"G = {lessons.point_inline(fam, fam.base)}, d'ordre {fam.order}")
    lines.append(f"k = {text(k)}")
    if reduce:
        lines.append(f"Remarque : n·G = O, on calcule donc avec k mod n = {text(used)}.")
    lines.append("")
    if used == 0:
        lines += ["Cas particulier : 0·G = O (point à l'infini), aucune opération.", ""]
    elif small:
        lines += [f"Écriture binaire : {used} = {used:b} en base 2 ({used.bit_length()} bits)", ""]
        lines += _step_lines(fam, run["steps"]) + [""]
    if small:
        lines.append(f"Résultat : {text(k)}·G = {lessons.point_inline(fam, result)}")
    else:
        lines += lessons.point_block(fam, "Clé publique Q = k·G", result)
    lines += ["", f"Opérations effectuées : {run['doublings']} doublement(s), {run['additions']} addition(s)", "",
              "Vérification :",
              f"  même résultat que la multiplication scalaire du projet : {'CORRECT' if ok else 'ÉCHEC'}"]
    return {"lines": lines, "performed": True, "ok": ok, "result": result,
            "doublings": run["doublings"], "additions": run["additions"]}
