"""Menu unique `main.py` — parties A et B cryptographiques : fonctionnement, rejet des altérations, secrets masqués."""

import pytest

import main
from cli.console import Console
from cli.menus import App
from crypto_layer import ecdsa, eddsa

VERIFY_OK, VERIFY_BAD = "SIGNATURE VALIDE", "SIGNATURE INVALIDE"


def make_app(inputs, secrets_inputs=()):
    """
    Adaptateur de tests : au menu principal, « 1 » ouvre l'Arithmétique modulaire et « 2 » ouvre le sous-menu
    « Algorithmes cryptographiques » (partie 1, entrée 3) ; ensuite les saisies sont celles du vrai menu (2 à 9).
    Le vrai menu n'a aucun raccourci.
    """
    queue, secret_queue, lines = list(inputs), list(secrets_inputs), []
    state = {"back": 0, "pending": []}
    holder = []

    def read(prompt=""):
        lines.append(prompt)
        level = holder[0].level if holder else None
        if level in ("part", "sub") and state["back"] and not state["pending"]:
            state["back"] -= 1                     # retour automatique après l'action
            return "0"
        if state["pending"]:
            return state["pending"].pop(0)
        if not queue:
            raise EOFError
        raw = str(queue.pop(0))
        if level == "main" and raw in {"1", "2"}:
            state.update(pending=["1"] if raw == "1" else ["3"], back=1 if raw == "1" else 0)
            return "1"                             # partie 1 : couche cryptographique
        return raw

    def read_secret(prompt=""):
        return str(secret_queue.pop(0)) if secret_queue else ""

    app = App(Console(read, lines.append, read_secret), difficulty=1)
    holder.append(app)
    return app, lines


def run_menu(inputs, secrets_inputs=()):
    app, lines = make_app(inputs, secrets_inputs)
    assert app.run() == 0
    return app, "\n".join(lines)


def test_main_is_the_single_entry_point_with_the_app():
    assert main.App is App and not hasattr(main, "DEBUG") and not hasattr(main, "state")


def test_ecdsa_flow_never_prints_secrets_by_default():
    app, out = run_menu(["2", "3", "mon message", "", "0", "0"])
    d, q = app.ab["ec_keys"]
    k = ecdsa.rfc6979_nonce(d, "mon message")
    assert f"{d:064x}" not in out and f"{d:x}" not in out
    assert f"{k:064x}" not in out and f"{k:x}" not in out
    assert "r||s" in out and ecdsa.public_key_to_bytes(q).hex() in out


def test_eddsa_flow_never_prints_secrets_by_default():
    app, out = run_menu(["2", "6", "mon message", "", "7", "", "", "", "", "", "0", "0"])
    secret, pub = app.ab["ed_keys"]
    a, prefix = eddsa.expand_secret(secret)
    assert secret.hex() not in out and prefix.hex() not in out and f"{a:x}" not in out
    assert VERIFY_OK in out and pub.hex() in out


def test_ecdsa_modified_message_and_tampered_signature_rejected():
    _, out = run_menu(["2", "3", "montant 100", "",
                       "4", "montant 900", "", "", "", "",        # message modifié
                       "4", "", "", "o", "", "", "0", "0"])        # signature falsifiée
    assert out.count(VERIFY_BAD) == 2 and VERIFY_OK not in out


def test_eddsa_modified_message_and_tampered_signature_rejected():
    _, out = run_menu(["2", "6", "montant 100", "",
                       "7", "montant 900", "", "", "", "",
                       "7", "", "", "o", "", "", "0", "0"])
    assert out.count(VERIFY_BAD) == 2 and VERIFY_OK not in out


def test_pasted_signature_and_public_key():
    d, q = ecdsa.generate_keypair()
    sig = ecdsa.sign(d, "hello")
    secret, pub = eddsa.generate_keypair()
    esig = eddsa.sign(secret, "hello")
    _, other_q = ecdsa.generate_keypair()
    app, lines = make_app([
        "2", "4", "hello", ecdsa.signature_to_bytes(sig).hex(), ecdsa.public_key_to_bytes(q).hex(), "",     # r||s
        "4", "hello", ecdsa.signature_to_der(sig).hex(), "", "",                                           # DER
        "4", "hello", ecdsa.signature_to_bytes(sig).hex(), ecdsa.public_key_to_bytes(other_q).hex(), "",   # mauvaise clé
        "4", "hello", "zz", "",                                                                          # illisible
        "7", "hello", esig.hex(), pub.hex(), "", "0", "0"])
    app.ab.update(ec_keys=(d, q), ec_sig=sig, ec_msg="hello", ed_keys=(secret, pub), ed_sig=esig, ed_msg="hello")
    assert app.run() == 0
    out = "\n".join(lines)
    assert out.count(VERIFY_OK) == 3 and out.count(VERIFY_BAD) == 1 and "illisible" in out


def test_invalid_user_keys_do_not_crash_and_are_not_echoed():
    app, out = run_menu(["2", "2", "", "5", "", "0", "0"], secrets_inputs=["abcd", "zz" * 32])
    assert "Clé privée invalide" in out
    assert app.ab["ec_keys"] is None and app.ab["ed_keys"] is None
    assert "zz" * 32 not in out


def test_user_supplied_keys_are_used_and_masked():
    key = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    app, out = run_menu(["2", "5", "", "0", "0"], secrets_inputs=[key])
    assert app.ab["ed_keys"][1].hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert key not in out
    app, out = run_menu(["2", "2", "", "0", "0"], secrets_inputs=[format(1, "064x")])
    assert app.ab["ec_keys"][1] == ecdsa.G and "0" * 63 + "1" not in out


def test_enter_alone_generates_random_keys_and_shows_public_data_only():
    app, out = run_menu(["2", "2", "", "5", "", "0", "0"])                     # Entrée = génération aléatoire
    d, q = app.ab["ec_keys"]
    secret, pub = app.ab["ed_keys"]
    assert ecdsa.public_key_to_bytes(q).hex() in out and pub.hex() in out
    assert "Empreinte" in out and "Clé valide      : True" in out
    assert f"{d:064x}" not in out and secret.hex() not in out


def test_verify_without_signature_and_invalid_choice():
    _, out = run_menu(["2", "4", "", "1", "abc", "7", "", "0", "0"])
    assert out.count("Aucune signature en mémoire") == 2 and out.count("Entrée invalide") == 1
    assert "Choix invalide : entrez 0 ou un numéro de 2 à 9" in out


def test_modular_menu():
    _, out = run_menu(["1", "5", "19", "7", "", "0"])
    assert "(a + b) mod n = 3" in out and "a^-1 mod n    = 3" in out and "a / b mod n   = 1" in out


def test_modular_menu_handles_bad_values():
    _, out = run_menu(["1", "abc", "4", "6", "8", "", "1", "3", "6", "0", "", "0"])
    assert "Entrez un entier valide" in out and "n'existe pas" in out


def test_compare_option():
    _, out = run_menu(["2", "8", "", "0", "0"])
    assert "[ÉCHEC]" not in out and "contrôles réussis" in out and "Tailles" in out


def test_eof_ends_cleanly():
    _, out = run_menu([])
    assert "Au revoir" in out
