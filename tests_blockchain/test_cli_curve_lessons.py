"""Module « Opérations sur les courbes elliptiques » : menu des 5 opérations, étapes détaillées (petites courbes), hexadécimal
complet (secp256k1, Ed25519), vérifications réellement effectuées, cas particuliers."""

import pytest

from cli import curve_lessons as L
from cli import curve_modes as cm
from conftest import scripted_app
from crypto_layer import eddsa
from crypto_layer import elliptic_curve as ec

TWO_G = (0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
         0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A)       # valeur publique connue de 2G


@pytest.fixture
def toy():
    return cm.teaching_family()            # y² = x³ + 2x + 2 mod 17, G = (5, 1) d'ordre 19


def text_of(lesson):
    return "\n".join(lesson["lines"])


def truth_points(p, a, b):
    return [(x, y) for x in range(p) for y in range(p) if (y * y - x ** 3 - a * x - b) % p == 0]


def textbook_add(p, a, P, Q):
    """Addition de référence écrite ici, indépendamment du projet (formules du cours, pow(-1))."""
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None
    lam = ((3 * P[0] ** 2 + a) * pow(2 * P[1], -1, p) if P == Q else (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p)) % p
    x3 = (lam * lam - P[0] - Q[0]) % p
    return x3, (lam * (P[0] - x3) - P[1]) % p


# --- Petite courbe modulo 17 : étapes détaillées, valeurs vérifiées à la main -----------------------------------------------------

def test_addition_steps_on_mod_17_match_hand_computation(toy):
    lesson = L.lesson_addition(toy, (5, 1), (6, 3))            # λ = (3-1)/(6-5) = 2 ; x3 = 4-5-6 = -7 ≡ 10 ; y3 = 2(5-10)-1 = -11 ≡ 6
    text = text_of(lesson)
    assert lesson["result"] == (10, 6) and lesson["ok"] is True
    for expected in ("--- ADDITION DE DEUX POINTS ---", "Étape 1 : pente λ", "Étape 2 : abscisse x3", "Étape 3 : ordonnée y3",
                     "numérateur   : y2 - y1 = 3 - 1 = 2", "dénominateur : x2 - x1 = 6 - 5 = 1", "inverse      :",
                     "λ            : 2 × 1 ≡ 2", "x3 = 2² - 5 - 6 ≡ 10", "y3 = 2(5 - 10) - 1 ≡ 6",
                     "P + Q = (10, 6)", "P + Q = (10, 6) : CORRECT"):
        assert expected in text, expected


def test_doubling_steps_on_mod_17(toy):
    lesson = L.lesson_doubling(toy, (5, 1))                     # λ = (3·25+2)/2 = 77·9 ≡ 13 ; 2P = (6, 3)
    text = text_of(lesson)
    assert lesson["result"] == (6, 3) and "λ            : 9 × 9 ≡ 13" in text and "2P = P + P = (6, 3) : CORRECT" in text


def test_every_pair_of_points_of_the_group_agrees_with_an_independent_textbook_computation(toy):
    points = [None] + truth_points(17, 2, 2)
    assert len(points) == 19
    for P in points:
        for Q in points:
            lesson = L.lesson_addition(toy, P, Q)
            assert lesson["performed"] and lesson["ok"] is True, (P, Q)
            assert lesson["result"] == textbook_add(17, 2, P, Q), (P, Q)


def test_scalar_multiplication_double_and_add_and_reference(toy):
    lesson = L.lesson_scalar(toy, (5, 1), 13)                   # 13G = (16, 4) (table classique de la courbe)
    text = text_of(lesson)
    assert lesson["result"] == (16, 4) and lesson["ok"] and "binaire 1101" in text
    assert "13·P = (16, 4) : CORRECT" in text and "méthode de référence" in text
    acc = None
    for _ in range(13):
        acc = textbook_add(17, 2, acc, (5, 1))
    assert acc == (16, 4)


def test_opposite_and_membership(toy):
    lesson = L.lesson_negation(toy, (5, 1))
    assert lesson["result"] == (5, 16) and "P + (-P) = neutre : CORRECT" in text_of(lesson)
    yes, no = L.lesson_membership(toy, (5, 1)), L.lesson_membership(toy, (5, 2))
    assert yes["result"] is True and "P APPARTIENT à la courbe" in text_of(yes)
    assert no["result"] is False and "N'APPARTIENT PAS" in text_of(no) and no["ok"] is True       # le diagnostic est cohérent


def test_values_are_computed_dynamically_on_another_curve():
    fam = cm.custom_family(97, 2, 3)
    pts = truth_points(97, 2, 3)
    assert len(pts) == 99
    for P, Q in ((pts[0], pts[5]), (pts[3], pts[3]), (pts[7], pts[60])):
        lesson = L.lesson_addition(fam, P, Q)
        assert lesson["result"] == textbook_add(97, 2, P, Q) and lesson["ok"]
        assert f"x1 = {P[0]}" not in text_of(lesson)            # pas de valeurs prédéfinies : celles saisies apparaissent
        assert f"P = ({P[0]}, {P[1]})" in text_of(lesson) or P == Q


# --- Cas particuliers et erreurs -------------------------------------------------------------------------------------------------

def test_points_not_on_curve_and_invalid_coordinates_are_refused_without_crash(toy):
    for pt, fragment in (((5, 2), "n'appartient pas à la courbe"), ((99, 1), "hors de l'intervalle"),
                         ((-1, 1), "hors de l'intervalle"), ((1.5, 2), "coordonnées invalides"), ("xy", "coordonnées invalides")):
        for lesson in (L.lesson_addition(toy, pt, (5, 1)), L.lesson_doubling(toy, pt), L.lesson_negation(toy, pt),
                       L.lesson_scalar(toy, pt, 3)):
            assert lesson["performed"] is False and lesson["ok"] is None and lesson["result"] is None
            assert "Opération NON EFFECTUÉE" in text_of(lesson) and fragment in text_of(lesson)
            assert "CORRECT" not in text_of(lesson)


def test_point_at_infinity_opposite_points_and_y_zero(toy):
    assert L.lesson_addition(toy, None, (5, 1))["result"] == (5, 1)
    assert "point à l'infini" in text_of(L.lesson_addition(toy, None, (5, 1)))
    opp = L.lesson_addition(toy, (5, 1), (5, 16))
    assert opp["result"] is None and "inverse modulaire inexistant" in text_of(opp) and "P + Q = O" in text_of(opp)
    fam = cm.custom_family(97, 2, 3)                        # (30, 0), (68, 0), (96, 0) : points d'ordre 2
    dbl = L.lesson_doubling(fam, (30, 0))
    assert dbl["result"] is None and dbl["ok"] and "inverse modulaire inexistant" in text_of(dbl) and "2P = O" in text_of(dbl)
    assert L.lesson_negation(fam, (30, 0))["result"] == (30, 0)
    assert L.lesson_doubling(toy, None)["result"] is None


def test_scalar_zero_negative_and_multiple_of_the_order(toy):
    zero = L.lesson_scalar(toy, (5, 1), 0)
    assert zero["result"] is None and "k = 0" in text_of(zero) and zero["ok"]
    neg = L.lesson_scalar(toy, (5, 1), -3)
    assert neg["result"] == toy.neg(toy.mult(3, (5, 1))) and neg["ok"] and "k < 0" in text_of(neg)
    full = L.lesson_scalar(toy, (5, 1), 19)
    assert full["result"] is None and "Ordre de P = 19" in text_of(full) and full["ok"]
    assert L.lesson_scalar(toy, (5, 1), 19 * 7 + 2)["result"] == (6, 3)


def test_correct_is_never_printed_when_the_check_fails(toy, monkeypatch):
    real_add = toy.add
    monkeypatch.setattr(toy, "add", lambda p, q: (6, 3) if (p, q) == ((5, 1), (6, 3)) else real_add(p, q))
    lesson = L.lesson_addition(toy, (5, 1), (6, 3))
    assert lesson["ok"] is False and "CORRECT" not in text_of(lesson) and "ÉCHEC" in text_of(lesson)
    big = cm.secp256k1_family()
    monkeypatch.setattr(big, "add", lambda p, q: ec.point_double(ec.G))
    wrong = L.lesson_addition(big, big.mult(3, big.base), big.mult(4, big.base), 3, 4)
    assert wrong["ok"] is False and "P + Q = (k1 + k2).G : ÉCHEC" in text_of(wrong)
    assert "(k1 + k2).G : CORRECT" not in text_of(wrong)


# --- secp256k1 : hexadécimal complet et relations ----------------------------------------------------------------------------------

def test_secp256k1_addition_shows_full_hex_and_checks_k1_plus_k2():
    fam = cm.secp256k1_family()
    k1, k2 = 0x1234567890ABCDEF, 0xFEDCBA0987654321
    P, Q = fam.mult(k1, fam.base), fam.mult(k2, fam.base)
    lesson = L.lesson_addition(fam, P, Q, k1, k2)
    text = text_of(lesson)
    assert lesson["ok"] and "--- ADDITION DE DEUX POINTS SUR SECP256K1 ---" in text
    for coord in (*P, *Q, *lesson["result"]):
        assert f"0x{coord:064x}" in text                          # coordonnées COMPLÈTES, non tronquées
    assert "Premier point P = k1.G" in text and "Deuxième point Q = k2.G" in text
    assert "P + Q = (k1 + k2).G : CORRECT" in text
    assert lesson["result"] == ec.base_mult((k1 + k2) % ec.N)     # fonction crypto indépendante du module d'affichage
    assert "λ" not in text and "Étape" not in text                # pas d'étapes modulaires intermédiaires


def test_secp256k1_doubling_known_value_negation_and_scalar():
    fam = cm.secp256k1_family()
    d = L.lesson_doubling(fam, ec.G, 1)
    assert d["result"] == TWO_G and "2P = (2·k1).G : CORRECT" in text_of(d) and "2P = P + P : CORRECT" in text_of(d)
    n = L.lesson_negation(fam, ec.G, 1)
    assert n["result"] == (ec.GX, ec.P - ec.GY) and "-P = (n - k1).G : CORRECT" in text_of(n)
    m = L.lesson_scalar(fam, ec.G, 2, 1)
    assert m["result"] == TWO_G and "k·P = (k·k1).G : CORRECT" in text_of(m)
    full = L.lesson_scalar(fam, ec.G, ec.N, 1)
    assert full["result"] is None and full["ok"] and "O (point à l'infini)" in text_of(full)


def test_secp256k1_points_given_by_coordinates_use_algebraic_relations():
    fam = cm.secp256k1_family()
    P, Q = fam.mult(11, fam.base), fam.mult(29, fam.base)
    lesson = L.lesson_addition(fam, P, Q)                         # k inconnus : on ne prétend pas vérifier (k1 + k2).G
    text = text_of(lesson)
    assert lesson["ok"] and "(k1 + k2).G" not in text and "(P + Q) - Q = P : CORRECT" in text and "P + Q = Q + P : CORRECT" in text
    assert "coordonnées saisies" in text
    assert L.lesson_addition(fam, (1, 2), P)["performed"] is False


# --- Ed25519 : opérations d'Edwards, jamais les formules de Weierstrass -------------------------------------------------------------

def test_ed25519_uses_its_own_operations_and_full_hex():
    fam = cm.EdwardsFamily()
    k1, k2 = 5, 7
    P, Q = fam.mult(k1, fam.base), fam.mult(k2, fam.base)
    lesson = L.lesson_addition(fam, P, Q, k1, k2)
    text = text_of(lesson)
    assert lesson["ok"] and "SUR ED25519" in text and "Edwards" in text and "λ" not in text
    assert lesson["result"] == eddsa.to_affine(eddsa.base_mult(12))
    for coord in (*P, *Q, *lesson["result"]):
        assert f"0x{coord:064x}" in text
    neg = L.lesson_negation(fam, P, k1)
    assert neg["result"] == ((-P[0]) % eddsa.P, P[1]) and "(-x, y)" in text_of(neg)
    assert L.lesson_doubling(fam, fam.base, 1)["result"] == eddsa.to_affine(eddsa.point_double(eddsa.B))
    assert L.lesson_scalar(fam, fam.base, eddsa.L, 1)["result"] == (0, 1)
    refused = L.lesson_addition(fam, ec.G, P)                    # un point de secp256k1 n'est pas sur Ed25519
    assert refused["performed"] is False


# --- Interface réelle : menu des cinq opérations -----------------------------------------------------------------------------------

def run(inputs):
    app, lines = scripted_app(inputs, 1, legacy=False)
    assert app.run() == 0
    return "\n".join(lines)


CURVE = ["1", "2"]                         # Couche cryptographique > Opérations sur les courbes elliptiques


def test_menu_lists_the_five_operations_and_runs_each_on_secp256k1():
    text = run(CURVE + ["1",
                        "1", "1", "",                            # appartenance de G
                        "2", "1", "2", "2", "3", "",             # addition 2G + 3G sur secp256k1
                        "3", "5", "",                            # doublement de 5G
                        "4", "1", "",                            # opposé de G
                        "5", "1", "13", "",                      # 13·G
                        "0", "0", "0"])
    for label in ("Vérifier l'appartenance d'un point à la courbe", "Addition de deux points P + Q", "Doublement d'un point P",
                  "Calcul du point opposé de P", "Multiplication scalaire kP"):
        assert label in text
    for expected in ("--- APPARTENANCE D'UN POINT À LA COURBE ---", "Vérification P + Q = 5·G : correct", "2P = (2·k1).G : CORRECT",
                     f"0x{ec.base_mult(10)[0]:064x}", "P + (-P) = neutre : CORRECT"):
        assert expected in text, expected
    assert "Weierstrass personnalisée" not in text


def test_curve_parameters_are_displayed_after_choosing_the_curve():
    text = run(CURVE + ["1", "0", "0", "0"])
    for expected in ("y² = x³ + 0·x + 7", f"p = 0x{ec.P:064x}", "a = 0", "b = 7", f"x = 0x{ec.GX:064x}", f"y = 0x{ec.GY:064x}",
                     f"n (ordre de G)    = 0x{ec.N:064x}"):
        assert expected in text, expected
    assert text.count("n (ordre de G)") == 1
    ed = run(CURVE + ["2", "0", "0", "0"])
    assert "a = -1" in ed and f"d = 0x{eddsa.D:064x}" in ed and f"n (ordre de G)    = 0x{eddsa.L:064x}" in ed


def test_menu_scalar_zero_and_negative():
    text = run(CURVE + ["1", "5", "1", "0", "", "5", "1", "-3", "", "0", "0", "0"])
    assert "k = 0" in text and "k < 0" in text and "O (point à l'infini)" in text


def test_menu_addition_accepts_large_hexadecimal_scalars():
    k1, k2 = 0xABCDEF, 0x123456
    text = run(CURVE + ["1", "2", "1", "2", hex(k1), hex(k2), "", "0", "0", "0"])
    p = ec.base_mult((k1 + k2) % ec.N)
    assert f"P + Q = {k1 + k2}·G : correct" in text and f"P + Q :\n    x = {p[0]:064x}\n    y = {p[1]:064x}" in text


def test_menu_ed25519_and_change_of_curve_and_all_operations_summary():
    # secp256k1 -> « 7 » change de courbe -> Ed25519 -> doublement de 9·B -> « 6 » résumé complet (P = B)
    text = run(CURVE + ["1", "7", "2", "3", "9", "", "6", "1", "2", "3", "", "0", "0", "0"])
    assert "Courbe : Ed25519" in text and "DOUBLEMENT D'UN POINT SUR ED25519" in text
    assert "2P = (2·k1).G : CORRECT" in text
    assert "---------------- RÉSULTATS ----------------" in text                     # ancien résumé conservé (option 6)
