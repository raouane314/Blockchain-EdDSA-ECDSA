"""Addition P + Q (ECDSA / EdDSA, courbe jouet / vraie courbe) et k·G par Double-and-Add : seuls des scalaires sont saisis."""

import pytest

from cli import curve_demos as D
from cli import curve_modes as cm
from conftest import scripted_app
from crypto_layer import eddsa
from crypto_layer import elliptic_curve as ec

# Multiples de G = (5, 1) sur y² = x³ + 2x + 2 mod 17 (table classique du cours, écrite en dur : référence indépendante)
MULTIPLES = [None, (5, 1), (6, 3), (10, 6), (3, 1), (9, 16), (16, 13), (0, 6), (13, 7), (7, 6),
             (7, 11), (13, 10), (0, 11), (16, 4), (9, 1), (3, 16), (10, 11), (6, 14), (5, 16)]


@pytest.fixture
def small():
    return cm.teaching_family()


@pytest.fixture
def big():
    return cm.secp256k1_family()


def stripped(demo):
    return [line.strip() for line in demo["lines"]]


def assert_lines(demo, expected):
    """Toutes les lignes attendues sont présentes, à l'identique et dans cet ordre."""
    remaining = iter(stripped(demo))
    for line in expected:
        assert line in remaining, f"{line!r} absente ou mal placée dans :\n" + "\n".join(demo["lines"])


# --- Démo 1 : addition ------------------------------------------------------------------------------------------------

def test_addition_chord_has_the_exact_requested_format(small):
    demo = D.demo_addition(small, 2, 3)
    assert demo["ok"] and demo["result"] == (9, 16) == small.mult(5, small.base)
    text = "\n".join(demo["lines"])
    assert text.startswith("P = 2·G = (6, 3)\nQ = 3·G = (10, 6)\n\nCas : addition de deux points distincts.\n")
    assert text.endswith("""
Étape 1 : pente λ
  λ = (y₂ - y₁) / (x₂ - x₁) = (y₂ - y₁) · (x₂ - x₁)⁻¹ (mod p)
  numérateur   : 6 - 3 = 3 ≡ 3 (mod 17)
  dénominateur : 10 - 6 = 4 ≡ 4 (mod 17)
  inverse      : 4⁻¹ ≡ 13 (mod 17), car 4·13 = 52 ≡ 1 (mod 17)
  λ = 3·13 = 39 ≡ 5 (mod 17)

Étape 2 : abscisse x₃
  x₃ = λ² - x₁ - x₂ (mod p)
  x₃ = 5² - 6 - 10 = 9 ≡ 9 (mod 17)

Étape 3 : ordonnée y₃
  y₃ = λ(x₁ - x₃) - y₁ (mod p)
  y₃ = 5·(6 - 9) - 3 = 5·(-3) - 3 = -18 ≡ 16 (mod 17)

Résultat : P + Q = (9, 16)
Vérification P + Q = 5·G : correct""")


def test_addition_tangent_shows_every_value(small):
    demo = D.demo_addition(small, 1, 1)
    assert demo["ok"] and demo["result"] == (6, 3)
    assert_lines(demo, [
        "Cas : doublement (P = Q).",
        "Étape 1 : pente λ (doublement, P = Q)", "λ = (3·x₁² + a) / (2·y₁) = (3·x₁² + a) · (2·y₁)⁻¹ (mod p)",
        "numérateur   : 3·5² + 2 = 77 ≡ 9 (mod 17)", "dénominateur : 2·1 = 2 ≡ 2 (mod 17)",
        "inverse      : 2⁻¹ ≡ 9 (mod 17), car 2·9 = 18 ≡ 1 (mod 17)", "λ = 9·9 = 81 ≡ 13 (mod 17)",
        "x₃ = λ² - 2·x₁ (mod p)", "x₃ = 13² - 2·5 = 159 ≡ 6 (mod 17)",
        "y₃ = 13·(5 - 6) - 1 = 13·(-1) - 1 = -14 ≡ 3 (mod 17)", "Résultat : P + Q = (6, 3)"])


@pytest.mark.parametrize("make", [cm.teaching_family, cm.secp256k1_family])
def test_addition_special_cases_are_explained_on_both_curves(make):
    fam = make()
    opposite = D.demo_addition(fam, 2, fam.order - 2)
    assert opposite["ok"] and opposite["result"] is ec.INFINITY
    if fam.modulus == 17:
        assert "droite (PQ) est verticale" in "\n".join(opposite["lines"])
    left, right, both = D.demo_addition(fam, 0, 3), D.demo_addition(fam, 3, 0), D.demo_addition(fam, 0, 0)
    assert left["ok"] and right["ok"] and left["result"] == right["result"] == fam.mult(3, fam.base)
    assert "P = 0·G" in left["lines"][0] and left["lines"][0].endswith("O (point à l'infini)")
    assert both["ok"] and both["result"] is ec.INFINITY
    for demo in (opposite, both):
        assert any(line.startswith(("Résultat : P + Q", "P + Q")) and line.endswith("O (point à l'infini)")
                   for line in demo["lines"])
    for demo in (opposite, left, right, both):
        assert "λ" not in "\n".join(demo["lines"])


def test_addition_every_pair_matches_the_table_and_steps_agree(small):
    """k de -2 à 20 : dépasse l'ordre 19 des deux côtés ; les ÉTAPES affichées sont comparées à la table."""
    for k1 in range(-2, 21):
        for k2 in range(-2, 21):
            demo = D.demo_addition(small, k1, k2)
            expected = MULTIPLES[(k1 + k2) % 19]
            _, computed = D.addition_steps(small, MULTIPLES[k1 % 19], MULTIPLES[k2 % 19])
            assert demo["ok"] and demo["result"] == computed == expected, (k1, k2)


def test_a_wrong_library_result_is_reported_as_failure(small, monkeypatch):
    monkeypatch.setattr(small, "add", lambda p, q: (5, 1))
    demo = D.demo_addition(small, 2, 3)
    assert demo["ok"] is False and stripped(demo)[-1] == "Vérification P + Q = 5·G : INCORRECT"


@pytest.mark.parametrize("k1,k2", [(3, 5), (4, 4), (0xABCDEF, ec.N - 5)])
def test_secp256k1_shows_only_the_coordinates(big, k1, k2):
    demo = D.demo_addition(big, k1, k2)
    (x1, y1), (x2, y2), (x3, y3) = ec.base_mult(k1), ec.base_mult(k2), ec.scalar_mult_affine((k1 + k2) % ec.N, ec.G)
    assert demo["ok"] and demo["result"] == (x3, y3)
    lines = demo["lines"]
    assert lines[1:3] == [f"    x = {x1:064x}", f"    y = {y1:064x}"] and lines[4:6] == [f"    x = {x2:064x}", f"    y = {y2:064x}"]
    assert lines[6:9] == ["P + Q :", f"    x = {x3:064x}", f"    y = {y3:064x}"] and len(lines) == 10


def test_secp256k1_matches_the_requested_example(big):
    text = "\n".join(D.demo_addition(big, 3, 5)["lines"])
    assert text.startswith("P = 3·G :\n    x = f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
    assert text.endswith("y = 5c4da8a741539949293d082a132d13b4c2e213d6ba5b7617b5da2cb76cbde904\nVérification P + Q = 8·G : correct")


@pytest.mark.parametrize("k1,k2", [(2, 3), (4, 4), (7, ec.N - 3)])
def test_weierstrass_formulas_agree_with_the_library_on_the_real_curve(big, k1, k2):
    assert D.addition_steps(big, ec.base_mult(k1), ec.base_mult(k2))[1] == ec.base_mult((k1 + k2) % ec.N)


# --- Addition EdDSA ---------------------------------------------------------------------------------------------------

# Multiples de B = (2, 22) sur -x² + y² = 1 + 2x²y² mod 29, écrits en dur
EDWARDS_MULTIPLES = [(0, 1), (2, 22), (20, 19), (18, 3), (11, 3), (9, 19), (27, 22)]


@pytest.fixture
def toy_ed():
    return cm.ToyEdwardsFamily()


def test_toy_edwards_curve_is_valid_and_complete(toy_ed):
    p, d = 29, 2
    points = [(x, y) for x in range(p) for y in range(p) if (-x * x + y * y - 1 - d * x * x * y * y) % p == 0]
    assert set(EDWARDS_MULTIPLES) <= set(points)
    assert pow(d, (p - 1) // 2, p) == p - 1 and pow(-1, (p - 1) // 2, p) == 1        # d non carré, a = -1 carré
    for P in points:                                       # aucun dénominateur nul, somme toujours sur la courbe
        for Q in points:
            assert toy_ed.add(P, Q) in points


def test_edwards_toy_addition_has_the_exact_requested_format(toy_ed):
    demo = D.demo_addition(toy_ed, 2, 3)
    assert demo["ok"] and demo["result"] == (9, 19)
    assert "\n".join(demo["lines"]) == """P = 2·B = (20, 19)
Q = 3·B = (18, 3)

Cas : addition de deux points distincts.

Étape 1 : terme commun aux deux dénominateurs
  t = d·x₁·x₂·y₁·y₂ (mod p)
  t = 2·20·18·19·3 = 41040 ≡ 5 (mod 29)

Étape 2 : abscisse x₃
  x₃ = (x₁y₂ + y₁x₂) / (1 + t) = (x₁y₂ + y₁x₂) · (1 + t)⁻¹ (mod p)
  numérateur   : 20·3 + 19·18 = 402 ≡ 25 (mod 29)
  dénominateur : 1 + 5 = 6 ≡ 6 (mod 29)
  inverse      : 6⁻¹ ≡ 5 (mod 29), car 6·5 = 30 ≡ 1 (mod 29)
  x₃ = 25·5 = 125 ≡ 9 (mod 29)

Étape 3 : ordonnée y₃
  y₃ = (y₁y₂ - a·x₁x₂) / (1 - t), avec a = -1 :
  y₃ = (y₁y₂ + x₁x₂) · (1 - t)⁻¹ (mod p)
  numérateur   : 19·3 + 20·18 = 417 ≡ 11 (mod 29)
  dénominateur : 1 - 5 = -4 ≡ 25 (mod 29)
  inverse      : 25⁻¹ ≡ 7 (mod 29), car 25·7 = 175 ≡ 1 (mod 29)
  y₃ = 11·7 = 77 ≡ 19 (mod 29)

Résultat : P + Q = (9, 19)
Vérification P + Q = 5·B : correct"""


def test_edwards_toy_every_pair_matches_the_table_and_names_the_case(toy_ed):
    for k1 in range(-2, 9):
        for k2 in range(-2, 9):
            demo = D.demo_addition(toy_ed, k1, k2)
            P, Q, expected = (EDWARDS_MULTIPLES[k % 7] for k in (k1, k2, k1 + k2))
            assert demo["ok"] and demo["result"] == D.edwards_addition_steps(toy_ed, P, Q)[1] == expected, (k1, k2)
            case = "neutre (0, 1) ;" if (0, 1) in (P, Q) else "points opposés" if expected == (0, 1) else \
                "doublement" if P == Q else "distincts"
            assert case in demo["lines"][3], (k1, k2)


def test_edwards_formulas_agree_with_the_library_on_the_real_curve(toy_ed):
    """Les formules affichées, appliquées à Edwards25519, redonnent exactement les résultats de crypto_layer."""
    toy_ed.modulus, toy_ed.d = eddsa.P, eddsa.D
    b = lambda k: eddsa.to_affine(eddsa.base_mult(k))
    for k1, k2 in ((7, 4), (5, 5), (3, eddsa.L - 3), (0, 9)):
        assert D.edwards_addition_steps(toy_ed, b(k1), b(k2))[1] == b((k1 + k2) % eddsa.L)
        assert toy_ed.add(b(k1), b(k2)) == b((k1 + k2) % eddsa.L)


def test_edwards25519_matches_the_requested_example():
    demo = D.demo_addition(cm.EdwardsFamily(), 7, 4)
    text = "\n".join(demo["lines"])
    assert demo["ok"] and demo["result"] == eddsa.to_affine(eddsa.base_mult(11)) and len(demo["lines"]) == 10
    assert text.startswith("P = 7·B :\n    x = 14568685fcf4bd4ee9e3ee194b1d810783e809f3bbf1ce955855981af50e4107")
    assert "P + Q :\n    x = 14e528b1154be417b6cf078dd6712438d381a5b2c593d552ff2fd2c1207cf3cb" in text
    assert text.endswith("Vérification P + Q = 11·B : correct")
    neutral = D.demo_addition(cm.EdwardsFamily(), 1, -1)
    assert neutral["ok"] and "P + Q : (0, 1) (élément neutre)" in neutral["lines"]


@pytest.mark.parametrize("make", [cm.secp256k1_family, cm.EdwardsFamily, cm.ToyEdwardsFamily])
def test_a_wrong_sum_is_reported_as_incorrect_on_every_curve(make, monkeypatch):
    fam = make()
    wrong = fam.base
    monkeypatch.setattr(fam, "add", lambda p, q: wrong)
    demo = D.demo_addition(fam, 2, 3)
    assert demo["ok"] is False and demo["lines"][-1].endswith(": INCORRECT")


# --- Démo 2 : Double-and-Add ------------------------------------------------------------------------------------------

def test_scalar_mult_shows_binary_and_each_step(small):
    demo = D.demo_scalar_mult(small, 13)
    assert demo["ok"] and demo["result"] == (16, 4) and (demo["doublings"], demo["additions"]) == (3, 2)
    assert_lines(demo, [
        "Écriture binaire : 13 = 1101 en base 2 (4 bits)",
        "bit 1 = 1 : départ          R = G = (5, 1)",
        "bit 2 = 1 : doublement      R = 2·(1·G) = 2·G = (6, 3)",
        "addition de G   R = 2·G + G = 3·G = (10, 6)",
        "bit 3 = 0 : doublement      R = 2·(3·G) = 6·G = (16, 13)",
        "bit 4 = 1 : doublement      R = 2·(6·G) = 12·G = (0, 11)",
        "addition de G   R = 12·G + G = 13·G = (16, 4)",
        "Résultat : 13·G = (16, 4)", "Opérations effectuées : 3 doublement(s), 2 addition(s)"])


def test_scalar_mult_matches_the_table_including_infinity_and_negative(small):
    for k in range(-20, 60):
        demo = D.demo_scalar_mult(small, k)
        assert demo["ok"] and demo["result"] == MULTIPLES[k % 19], k
    assert "O (point à l'infini)" in "\n".join(D.demo_scalar_mult(small, 19)["lines"])
    assert "k mod n = 16" in "\n".join(D.demo_scalar_mult(small, -3)["lines"])


def test_addition_step_that_lands_on_infinity_is_still_displayed(small):
    # 19 = 10011 : la dernière addition 18·G + G donne O, représenté par None ; elle ne doit pas être omise
    assert_lines(D.demo_scalar_mult(small, 19), ["addition de G   R = 18·G + G = 19·G = O (point à l'infini)"])


def test_huge_scalar_is_reduced_on_the_small_curve(small):
    demo = D.demo_scalar_mult(small, 10 ** 60)
    assert demo["ok"] and demo["result"] == MULTIPLES[10 ** 60 % 19] and len(demo["lines"]) < 40


@pytest.mark.parametrize("k", [1, 2, 0xDEADBEEF, ec.N - 1])
def test_scalar_mult_on_secp256k1_gives_public_key_and_operation_counts(big, k):
    demo = D.demo_scalar_mult(big, k)
    text, Q = "\n".join(demo["lines"]), ec.base_mult(k)
    assert demo["ok"] and demo["result"] == Q and f"0x{Q[0]:064x}" in text and f"0x{Q[1]:064x}" in text
    assert demo["doublings"] == k.bit_length() - 1 and demo["additions"] == bin(k).count("1") - 1
    assert f"{demo['doublings']} doublement(s), {demo['additions']} addition(s)" in text
    assert "bit 1" not in text


def test_double_and_add_rejects_negative(small):
    with pytest.raises(ValueError):
        D.double_and_add(small, -1)


# --- Menu réel --------------------------------------------------------------------------------------------------------

def run(inputs):
    app, lines = scripted_app(inputs, 1, legacy=False)
    assert app.run() == 0
    return "\n".join(lines)


def test_menu_option_2_offers_ecdsa_and_eddsa_with_toy_and_real_curves():
    text = run(["1", "2", "1",
                "2", "1", "1", "2", "3", "",                     # ECDSA, courbe jouet
                "2", "1", "2", "3", "5", "",                     # ECDSA, secp256k1
                "2", "2", "1", "2", "3", "",                     # EdDSA, courbe jouet
                "2", "2", "2", "7", "4", "",                     # EdDSA, Edwards25519
                "0", "0", "0"])
    for expected in ("Paramètres : p = 17, a = 2, b = 2, G = (5, 1), ordre de G : n = 19", "Résultat : P + Q = (9, 16)",
                     "Vérification P + Q = 8·G : correct",
                     "Paramètres : p = 29, a = -1, d = 2, B = (2, 22), ordre de B : L = 7", "Résultat : P + Q = (9, 19)",
                     "Addition de deux points sur Edwards25519", "Vérification P + Q = 11·B : correct"):
        assert expected in text, expected
    assert "INCORRECT" not in text and "Au revoir" in text and "Démo : addition" not in text


def test_menu_option_2_defaults_and_invalid_scalar():
    text = run(["1", "2", "2", "2", "", "", "", "", "", "0", "0", "0"])          # Entrée partout : ECDSA, jouet, 2 et 3
    assert "Résultat : P + Q = (9, 16)" in text
    text = run(["1", "2", "1", "2", "2", "1", "abc", "2", "3", "", "0", "0", "0"])
    assert text.count("scalaire invalide") == 1 and "Résultat : P + Q = (9, 19)" in text


def test_menu_option_8_is_the_scalar_multiplication_demo():
    text = run(["1", "2", "1", "8", "1", "13", "", "8", "2", "0xDEADBEEF", "", "0", "0", "0"])
    assert "Résultat : 13·G = (16, 4)" in text and f"0x{ec.base_mult(0xDEADBEEF)[0]:064x}" in text
