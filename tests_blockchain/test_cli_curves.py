"""Module « Opérations sur les courbes elliptiques » : calculs, signalement des opérations impossibles, saisies, menu."""

import pytest

from cli import curve_modes as cm
from crypto_layer import eddsa
from crypto_layer import elliptic_curve as ec
from conftest import scripted_app

MISSING = cm.MISSING


def by_label(result):
    return {op["label"]: op for op in result["operations"]}


# --- Courbe personnalisée y² = x³ + 2x + 3 mod 97 (|E| = 100, P = (3, 6) d'ordre 5) --------------------------------------------

@pytest.fixture
def toy():
    return cm.custom_family(97, 2, 3)


def test_toy_curve_all_operations_with_hand_checked_values(toy):
    ops = by_label(cm.compute_operations(toy, (3, 6), (80, 10), 7))
    assert ops["Appartenance de P"]["value"] and ops["Appartenance de Q"]["value"]
    assert ops["Opposé -P"]["value"] == (3, 91)                  # (x, -y mod 97)
    assert ops["Doublement 2P"]["value"] == (80, 10)             # λ = (3·9 + 2)/(12) mod 97 -> calculé à la main
    assert ops["Addition P + Q"]["value"] == (80, 87)
    assert ops["Multiplication scalaire k·P"]["value"] == (80, 10)      # 7P = 2P car P est d'ordre 5
    lam = (3 * 3 * 3 + 2) * pow(2 * 6, -1, 97) % 97
    x3 = (lam * lam - 6) % 97
    assert (x3, (lam * (3 - x3) - 6) % 97) == (80, 10)


def test_toy_curve_checks_all_pass_and_order_reported(toy):
    res = cm.compute_operations(toy, (3, 6), (80, 10), 7)
    assert res["checks"] and all(ok for _, ok in res["checks"])
    assert any("Ordre du point P (énumération) : 5" in line for line in res["info"])
    assert any("k mod ordre = 2" in line for line in res["info"])


def test_point_not_on_curve_is_reported_and_dependent_operations_refused(toy):
    res = cm.compute_operations(toy, (3, 7), (80, 10), 7)
    ops = by_label(res)
    assert ops["Appartenance de P"]["value"] is False
    for label in ("Addition P + Q", "Doublement 2P", "Opposé -P", "Multiplication scalaire k·P"):
        assert ops[label]["status"] == "impossible" and "n'appartient pas" in ops[label]["note"], label
    assert ops["Doublement 2Q"]["status"] == "ok" and ops["Opposé -Q"]["status"] == "ok"      # Q reste valide
    assert res["checks"] == []


def test_missing_second_point_and_scalar_are_reported(toy):
    ops = by_label(cm.compute_operations(toy, (3, 6), MISSING, MISSING))
    assert ops["Addition P + Q"]["status"] == "impossible" and "Q non fourni" in ops["Addition P + Q"]["note"]
    assert ops["Doublement 2Q"]["status"] == "impossible" and ops["Opposé -Q"]["status"] == "impossible"
    assert ops["Multiplication scalaire k·P"]["note"] == "scalaire k non fourni"
    assert ops["Doublement 2P"]["status"] == "ok" and ops["Opposé -P"]["status"] == "ok"


def test_p_plus_opposite_and_equal_points(toy):
    res = cm.compute_operations(toy, (3, 6), (3, 91), 0)
    ops = by_label(res)
    assert ops["Addition P + Q"]["value"] is ec.INFINITY                   # P + (-P) = O
    assert ops["Multiplication scalaire k·P"]["value"] is ec.INFINITY and "k = 0" in ops["Multiplication scalaire k·P"]["note"]
    same = by_label(cm.compute_operations(toy, (3, 6), (3, 6), 1))
    assert same["Addition P + Q"]["value"] == (80, 10) and "doublement" in same["Addition P + Q"]["note"]


def test_point_of_order_two_has_infinite_double():
    curve = cm.custom_family(7, 1, 0)                      # y² = x³ + x mod 7 : (0, 0) est d'ordre 2
    res = cm.compute_operations(curve, (0, 0), MISSING, 3)
    ops = by_label(res)
    assert ops["Doublement 2P"]["value"] is ec.INFINITY and "ordre 2" in ops["Doublement 2P"]["note"]
    assert ops["Multiplication scalaire k·P"]["value"] == (0, 0)


def test_negative_scalar(toy):
    ops = by_label(cm.compute_operations(toy, (3, 6), MISSING, -2))
    assert ops["Multiplication scalaire k·P"]["value"] == toy.neg(toy.double((3, 6)))


# --- secp256k1 ---------------------------------------------------------------------------------------------------------------------------

def test_secp256k1_with_generator_matches_known_values():
    fam = cm.secp256k1_family()
    ops = by_label(cm.compute_operations(fam, ec.G, MISSING, 2))
    two_g = (0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
             0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A)       # valeur de référence publique de 2G
    assert ops["Doublement 2P"]["value"] == two_g and ops["Multiplication scalaire k·P"]["value"] == two_g
    assert ops["Opposé -P"]["value"] == (ec.GX, ec.P - ec.GY)
    res = cm.compute_operations(fam, ec.G, MISSING, ec.N)
    assert by_label(res)["Multiplication scalaire k·P"]["value"] is ec.INFINITY
    assert all(ok for _, ok in res["checks"]) and any("ordre du groupe" in label for label, _ in res["checks"])


def test_secp256k1_rejects_ed25519_base_point_and_out_of_range():
    fam = cm.secp256k1_family()
    ed_bx, ed_by = cm.EdwardsFamily.base
    assert by_label(cm.compute_operations(fam, (ed_bx, ed_by), MISSING, 3))["Appartenance de P"]["value"] is False
    assert by_label(cm.compute_operations(fam, (ec.GX + ec.P, ec.GY), MISSING, 3))["Appartenance de P"]["value"] is False
    assert by_label(cm.compute_operations(fam, (-1, 5), MISSING, 3))["Appartenance de P"]["value"] is False


# --- Ed25519 : formules propres à la courbe (jamais celles de secp256k1) -------------------------------------------------------------

def test_ed25519_uses_edwards_formulas():
    fam = cm.EdwardsFamily()
    bx, by = fam.base
    ops = by_label(cm.compute_operations(fam, fam.base, MISSING, 5))
    assert ops["Opposé -P"]["value"] == ((-bx) % eddsa.P, by)               # (-x, y), et non (x, -y)
    assert ops["Doublement 2P"]["value"] == eddsa.to_affine(eddsa.scalar_mult(2, eddsa.B))
    assert ops["Multiplication scalaire k·P"]["value"] == eddsa.to_affine(eddsa.scalar_mult(5, eddsa.B))
    assert fam.neutral() == (0, 1) and not fam.is_neutral(fam.base)
    assert fam.add(fam.base, fam.neg(fam.base)) == (0, 1)                   # P + (-P) = (0, 1), pas un point à l'infini
    assert fam.mult(eddsa.L, fam.base) == (0, 1)


def test_ed25519_base_point_is_the_rfc8032_one():
    bx, by = cm.EdwardsFamily.base
    assert by == 0x6666666666666666666666666666666666666666666666666666666666666658
    assert bx == 0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A


def test_ed25519_rejects_weierstrass_point_and_accepts_neutral():
    fam = cm.EdwardsFamily()
    assert by_label(cm.compute_operations(fam, ec.G, MISSING, 3))["Appartenance de P"]["value"] is False
    neutral = by_label(cm.compute_operations(fam, (0, 1), MISSING, 5))
    assert neutral["Appartenance de P"]["value"] is True and neutral["Doublement 2P"]["value"] == (0, 1)
    assert neutral["Multiplication scalaire k·P"]["value"] == (0, 1)


def test_ed25519_small_order_point_and_cofactor_check():
    fam = cm.EdwardsFamily()
    # (0, -1) est d'ordre 2 sur Edwards25519 : il est sur la courbe, mais PAS dans le sous-groupe d'ordre premier L
    pt = (0, eddsa.P - 1)
    res = cm.compute_operations(fam, pt, MISSING, 3)
    ops = by_label(res)
    assert ops["Appartenance de P"]["value"] is True and ops["Doublement 2P"]["value"] == (0, 1)
    assert fam.mult(eddsa.L, pt) == pt                                      # L impair : L·P = P (ordre 2)
    assert all(ok for _, ok in res["checks"])                               # mais (8·L)·P = neutre


def test_ed25519_out_of_range_coordinates_rejected():
    fam = cm.EdwardsFamily()
    bx, by = fam.base
    assert not fam.is_on_curve((bx + eddsa.P, by)) and not fam.is_on_curve((bx, -by))
    assert not fam.is_on_curve((1.5, 2)) and not fam.is_on_curve("x")


# --- Paramètres personnalisés invalides -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("p,a,b", [(91, 2, 3), (97, 0, 0), (4, 1, 1), (97, 2, 97)])
def test_custom_family_rejects_bad_parameters(p, a, b):
    with pytest.raises(ec.InvalidCurveError):
        cm.custom_family(p, a, b)


def test_parse_int():
    assert cm.parse_int("42") == 42 and cm.parse_int("0x2A") == 42 and cm.parse_int(" -7 ") == -7
    assert cm.parse_int("-0x10") == -16 and cm.parse_int("1_000") == 1000
    for bad in ("", "abc", "1.5", "0xZZ", "12 34"):
        with pytest.raises(cm.ParseError) as exc:
            cm.parse_int(bad, "x")
        assert bad not in str(exc.value) or bad == ""


# --- Interface : option 6 du menu des opérations = « toutes les opérations en une fois » (résumé court) ------------------------------------------

def run(inputs):
    app, lines = scripted_app(inputs, 1, legacy=False)
    assert app.run() == 0
    return "\n".join(lines)


def results(text):
    """Section RÉSULTATS de la première exécution : dictionnaire libellé -> texte."""
    block = text.split("RÉSULTATS")[1].split("--------------------------------------------")[0]
    return {line.split(":", 1)[0].strip(): line.split(":", 1)[1].strip() for line in block.splitlines() if ":" in line}


def test_menu_runs_every_operation_in_one_execution():
    # secp256k1 : P = 3·G, Q = 5·G, k = 7 (le point est défini par son scalaire : toujours sur la courbe)
    text = run(["1", "2", "1", "6", "3", "5", "7", "", "0", "0", "0"])
    res = results(text)
    P, Q = ec.scalar_mult(3, ec.G), ec.scalar_mult(5, ec.G)
    fmt = lambda pt: f"({pt[0]}, {pt[1]})"
    assert res["Appartenance de P"] == "OUI" and res["Appartenance de Q"] == "OUI"
    assert res["Addition P + Q"] == fmt(ec.scalar_mult(8, ec.G)) and res["Doublement 2P"] == fmt(ec.scalar_mult(6, ec.G))
    assert res["Opposé -P"] == fmt((P[0], ec.P - P[1])) and res["Doublement 2Q"] == fmt(ec.scalar_mult(10, ec.G))
    assert res["Multiplication 7P"] == fmt(ec.scalar_mult(21, ec.G)) and res["Vérifications"].endswith("réussies")
    assert "NON EFFECTUÉ" not in text and text.count("OPÉRATIONS SUR LES COURBES ELLIPTIQUES") == 1


def test_presentation_is_short_no_formula_no_intermediate_step_no_hex():
    text = run(["1", "2", "1", "6", "1", "2", "5", "", "0", "0", "0"])         # P = G, Q = 2G, k = 5
    out = text.split("Courbe (1-2)")[1].split("Appuyez")[0]
    assert "---------------- RÉSULTATS ----------------" in out
    for forbidden in ("λ", "pente", "Équation", "Formule", "Étape", "0x", "y² =", "mod p"):
        assert forbidden not in out.split("RÉSULTATS")[1], forbidden
    five_g = ec.scalar_mult(5, ec.G)
    assert "Multiplication 5P" in out and f"({five_g[0]}, {five_g[1]})" in out


def test_missing_data_status(toy):
    lines = "\n".join(cm.result_lines(toy, cm.compute_operations(toy, (3, 6), MISSING, MISSING)))
    res = {line.split(":")[0].strip(): line.split(":")[1].strip() for line in lines.splitlines() if ":" in line}
    assert res["Appartenance de P"] == "OUI" and res["Appartenance de Q"] == "NON FOURNI"
    assert res["Addition P + Q"] == "NON EFFECTUÉE" and res["Doublement 2Q"] == "NON EFFECTUÉE"
    assert res["Opposé -Q"] == "NON EFFECTUÉ" and res["Multiplication kP"] == "NON EFFECTUÉE"


def test_points_off_the_curve_status():
    """P = (6, 9), Q = (3, -2) sur secp256k1 : le calcul refuse toujours un point hors courbe (impossible par le menu)."""
    fam = cm.secp256k1_family()
    result = cm.compute_operations(fam, (6, 9), (3, -2), 8)
    text = "\n".join(cm.result_lines(fam, result, 8))
    assert text.count("NON EFFECTUÉE") == 4 and text.count(": NON EFFECTUÉ\n") == 2
    assert "Le point P n'appartient pas à la courbe." in cm.remark_lines(result)


@pytest.mark.parametrize("curve", ["1", "2"])
def test_menu_never_asks_for_coordinates(curve):
    text = run(["1", "2", curve, "1", "3", "", "2", curve, "2", "2", "3", "", "3", "4", "", "4", "5", "", "5", "6", "7", "",
                "6", "2", "3", "4", "", "0", "0", "0"])
    prompts = text.split("OPÉRATIONS SUR LA COURBE", 1)[1]
    assert "Entrez k1 (P = k1·G) : " in prompts and "Premier point P = k·" in prompts
    assert not any(line in ("  x = ", "  y = ") for line in prompts.splitlines())
    assert "NON EFFECTUÉ" not in text and "ÉCHEC" not in text and "Au revoir" in text


def test_menu_ed25519_uses_edwards_results():
    bx, by = cm.EdwardsFamily.base
    res = results(run(["1", "2", "2", "6", "1", "2", "9", "", "0", "0", "0"]))
    nine_b = eddsa.to_affine(eddsa.scalar_mult(9, eddsa.B))
    assert res["Opposé -P"] == f"({eddsa.P - bx}, {by})"                    # (-x, y), pas (x, -y)
    assert res["Multiplication 9P"] == f"({nine_b[0]}, {nine_b[1]})"
    done, total = res["Vérifications"].split(" ")[0].split("/")
    assert done == total and int(total) >= 5


def test_menu_invalid_inputs_do_not_crash_and_reask():
    text = run(["1", "2", "1", "6", "", "1", "2", "x", "5", "", "0", "0", "0"])   # vide puis non numérique : redemandé
    assert text.count("scalaire invalide") == 2 and "Multiplication 5P" in text


def test_only_ecdsa_and_eddsa_curves_are_offered():
    text = run(["1", "2", "3", "1", "0", "0", "0", "0"])        # « 3 » n'existe plus : saisie refusée puis redemandée
    assert "1 = secp256k1 (ECDSA), 2 = Ed25519 (EdDSA)" in text and "(1-2)" in text and "Weierstrass personnalisée" not in text


def test_menu_hex_scalar_input():
    text = run(["1", "2", "1", "6", "0x3", "0x1", "0x7", "", "0", "0", "0"])
    assert results(text)["Multiplication 7P"] == f"({ec.scalar_mult(21, ec.G)[0]}, {ec.scalar_mult(21, ec.G)[1]})"


def test_menu_stays_usable_after_run():
    text = run(["1", "2", "1", "6", "1", "2", "3", "", "0", "0", "0"])
    assert "Au revoir" in text and text.count("COUCHE CRYPTOGRAPHIQUE") >= 2
