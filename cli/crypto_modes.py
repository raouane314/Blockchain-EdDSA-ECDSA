"""
Parties A et B (primitives) du menu : arithmétique modulaire, clés, signature et vérification ECDSA et Ed25519,
comparaison avec la bibliothèque de référence. Ces fonctions reprennent celles de l'ancien ``main.py`` :
les calculs viennent de ``crypto_layer`` ; ici il n'y a que le dialogue.

Les secrets (clé privée, graine, nonces) ne sont JAMAIS affichés ici : voir ``cli/secrets.py`` (option 27).
Les messages d'erreur ne recopient jamais une saisie secrète.
"""

import hashlib

from benchmarks import benchmark
from crypto_layer import ecdsa, eddsa
from crypto_layer import modular_arithmetic as ma

from .session import KeyImportError, parse_private_key


# --- Petits utilitaires ---------------------------------------------------------------------------------------

def fingerprint(public_bytes):
    """Empreinte courte d'une clé publique (8 octets de son SHA-256) pour la reconnaître."""
    return hashlib.sha256(public_bytes).hexdigest()[:16]


def flip_one_bit(data):
    """Copie de ``data`` dont le bit 0 du dernier octet est inversé."""
    return data[:-1] + bytes([data[-1] ^ 1])


def verdict(ok):
    return "SIGNATURE VALIDE ✔" if ok else "SIGNATURE INVALIDE ✘"


def _ask_integer(c, prompt):
    """Entier relatif saisi au clavier (redemande tant que la saisie n'est pas un entier)."""
    while True:
        try:
            return int(c.ask(f"{prompt} : "))
        except ValueError:
            c.say("  -> Entrez un entier valide.")


# --- Option 1 : arithmétique modulaire -------------------------------------------------------------------------

def mode_modular(app):
    c = app.console
    c.title("ARITHMÉTIQUE MODULAIRE")
    a, b, n = _ask_integer(c, "a"), _ask_integer(c, "b"), _ask_integer(c, "n (module, entier > 0)")
    say = c.say
    try:
        say(f"(a + b) mod n = {ma.mod_add(a, b, n)}")
        say(f"(a - b) mod n = {ma.mod_sub(a, b, n)}")
        say(f"(a * b) mod n = {ma.mod_mul(a, b, n)}")
        if b >= 0:
            say(f"a^b mod n     = {ma.mod_pow(a, b, n)}   (exponentiation rapide)")
        say(f"pgcd(a, b)    = {ma.gcd(a, b)}")
        g, x, y = ma.extended_gcd(a, b)
        say(f"Bézout        : {a}*({x}) + {b}*({y}) = {g}")
        try:
            say(f"a^-1 mod n    = {ma.mod_inv(a, n)}")
        except ma.ModularInverseError as exc:
            say(f"a^-1 mod n    : n'existe pas ({exc})")
        try:
            say(f"a / b mod n   = {ma.mod_div(a, b, n)}   (= a * b^-1 mod n)")
        except ma.ModularInverseError as exc:
            say(f"a / b mod n   : n'existe pas, b non inversible ({exc})")
    except (ValueError, TypeError) as exc:
        c.error(f"Entrée invalide : {exc}")
    c.pause()


# --- Gestion des clés --------------------------------------------------------------------------------------------

def _set_ecdsa_keys(app, d):
    q = ecdsa.public_key_from_private(d)
    app.ab["ec_keys"], app.ab["ec_sig"], app.ab["ec_msg"] = (d, q), None, None
    _show_ecdsa_public(app)


def _show_ecdsa_public(app):
    c = app.console
    d, q = app.ab["ec_keys"]
    compressed = ecdsa.public_key_to_bytes(q)
    c.say("Algorithme      : ECDSA, courbe secp256k1")
    c.say("Clé privée      : en mémoire (masquée ; consultation explicite : menu Paramètres, « Afficher temporairement les clés privées »)")
    c.say(f"Clé publique Q  : {compressed.hex()}   (SEC1 compressé, 33 octets)")
    c.say(f"Empreinte       : {fingerprint(compressed)}")
    c.say(f"Clé valide      : {ecdsa.is_valid_public_key(q)}   (Q ≠ O, sur la courbe, n·Q = O)")


def mode_ecdsa_keys(app):
    c = app.console
    while True:
        choice = c.menu("CLÉS ECDSA (secp256k1)",
                        ["Générer une paire de clés aléatoire", "Importer une clé privée (saisie masquée)",
                         "Afficher la clé publique et l'empreinte de la session",
                         "Valider une clé publique (hexadécimal SEC1)"])
        if choice == 0:
            return
        if choice == 1:
            _set_ecdsa_keys(app, ecdsa.generate_private_key())
        elif choice == 2:
            raw = c.ask_secret("Clé privée ECDSA : 64 caractères hexadécimaux, saisie masquée (Entrée = annuler) ")
            if raw:
                try:
                    _set_ecdsa_keys(app, parse_private_key("ECDSA", raw))
                except (KeyImportError, ecdsa.ECDSAError) as exc:
                    c.error(f"Clé privée invalide : {exc}")      # le message ne contient jamais la saisie
        elif choice == 3:
            if app.ab["ec_keys"]:
                _show_ecdsa_public(app)
            else:
                c.error("Aucune clé ECDSA en mémoire : générez-en une.")
        else:
            raw = c.ask("Clé publique SEC1 en hexadécimal (33 ou 65 octets) : ")
            try:
                q = ecdsa.public_key_from_bytes(bytes.fromhex(raw))
                c.ok(f"Clé publique valide : point de secp256k1 d'ordre n. Empreinte {fingerprint(bytes.fromhex(raw))}")
            except (ValueError, ecdsa.ECDSAError) as exc:
                c.error(f"Clé publique rejetée : {exc}")
        c.pause()


def _set_eddsa_keys(app, secret):
    pub = eddsa.public_key_from_secret(secret)
    app.ab["ed_keys"], app.ab["ed_sig"], app.ab["ed_msg"] = (secret, pub), None, None
    _show_eddsa_public(app)


def _show_eddsa_public(app):
    c = app.console
    _, pub = app.ab["ed_keys"]
    c.say("Algorithme      : EdDSA, courbe Ed25519 (RFC 8032)")
    c.say("Graine secrète  : en mémoire (masquée ; consultation explicite : menu Paramètres, « Afficher temporairement les clés privées »)")
    c.say(f"Clé publique A  : {pub.hex()}   (32 octets)")
    c.say(f"Empreinte       : {fingerprint(pub)}")
    c.say(f"Clé valide      : {_ed_public_key_ok(pub)}   (point décodable, pas d'ordre faible)")


def _ed_public_key_ok(pub):
    try:
        point = eddsa.point_decompress(pub)
        return point is not None and not eddsa.is_small_order(point)
    except (ValueError, eddsa.EdDSAError):
        return False


def mode_eddsa_keys(app):
    c = app.console
    while True:
        choice = c.menu("CLÉS Ed25519",
                        ["Générer une paire de clés aléatoire", "Importer une graine secrète (saisie masquée)",
                         "Afficher la clé publique et l'empreinte de la session",
                         "Valider une clé publique (64 caractères hexadécimaux)"])
        if choice == 0:
            return
        if choice == 1:
            _set_eddsa_keys(app, eddsa.generate_secret_key())
        elif choice == 2:
            raw = c.ask_secret("Graine Ed25519 : 64 caractères hexadécimaux, saisie masquée (Entrée = annuler) ")
            if raw:
                try:
                    _set_eddsa_keys(app, parse_private_key("EdDSA", raw))
                except (KeyImportError, eddsa.EdDSAError) as exc:
                    c.error(f"Graine invalide : {exc}")
        elif choice == 3:
            if app.ab["ed_keys"]:
                _show_eddsa_public(app)
            else:
                c.error("Aucune clé Ed25519 en mémoire : générez-en une.")
        else:
            raw = c.ask("Clé publique Ed25519 (64 caractères hexadécimaux) : ")
            try:
                data = bytes.fromhex(raw)
            except ValueError:
                c.error("Clé publique illisible : hexadécimal invalide.")
            else:
                if len(data) == 32 and _ed_public_key_ok(data):
                    c.ok(f"Clé publique valide. Empreinte {fingerprint(data)}")
                else:
                    c.error("Clé publique rejetée : 32 octets, point valide et d'ordre non faible attendus.")
        c.pause()


# --- Signature et vérification ECDSA ----------------------------------------------------------------------------------

def _parse_ecdsa_signature(text):
    """Accepte r||s (128 caractères hexadécimaux) ou une signature DER hexadécimale."""
    data = bytes.fromhex(text)
    return ecdsa.signature_from_bytes(data) if len(data) == 64 else ecdsa.signature_from_der(data)


def mode_ecdsa_sign_verify(app):
    c = app.console
    while True:
        choice = c.menu("SIGNATURE ET VÉRIFICATION ECDSA (secp256k1)", ["Signer un message", "Vérifier une signature"])
        if choice == 0:
            return
        (_ecdsa_sign if choice == 1 else _ecdsa_verify)(app)
        c.pause()


def _ecdsa_sign(app):
    c = app.console
    if not app.ab["ec_keys"]:
        c.say("Aucune clé en mémoire : génération d'une paire aléatoire.")
        _set_ecdsa_keys(app, ecdsa.generate_private_key())
    c.section("Signature ECDSA")
    msg = c.prompt("Message à signer", "Bonjour ECDSA")
    d, _ = app.ab["ec_keys"]
    r, s = ecdsa.sign(d, msg)
    app.ab["ec_sig"], app.ab["ec_msg"] = (r, s), msg
    c.say(f"Hachage SHA-256 : {ecdsa.hash_message(msg):064x}")
    c.say(f"r               : {r:064x}")
    c.say(f"s               : {s:064x}   (low-S : {s <= ecdsa.N // 2})")
    c.say(f"Signature r||s  : {ecdsa.signature_to_bytes((r, s)).hex()}  (64 octets)")
    der = ecdsa.signature_to_der((r, s))
    c.say(f"Signature DER   : {der.hex()}  ({len(der)} octets)")
    c.say("Nonce k         : déterministe (RFC 6979), masqué (menu Paramètres, « Afficher temporairement les clés privées »)")


def _ecdsa_verify(app):
    c = app.console
    if not (app.ab["ec_keys"] and app.ab["ec_sig"]):
        c.error("Aucune signature en mémoire : signez d'abord un message.")
        return
    c.section("Vérification ECDSA")
    c.say(f"Message signé : {app.ab['ec_msg']!r}")
    msg = c.prompt("Message à vérifier (modifiez-le pour tester le rejet)", app.ab["ec_msg"])
    sig = app.ab["ec_sig"]
    raw = c.prompt("Signature à vérifier, r||s ou DER en hexadécimal (Entrée = signature de la session)")
    if raw:
        try:
            sig = _parse_ecdsa_signature(raw)
        except (ValueError, ecdsa.ECDSAError) as exc:
            c.error(f"Signature illisible : {exc}")
            return
    elif c.confirm("Falsifier la signature en inversant un bit ?"):
        sig = ecdsa.signature_from_bytes(flip_one_bit(ecdsa.signature_to_bytes(sig)))
        c.say("Un bit de s a été inversé.")
    q = app.ab["ec_keys"][1]
    raw_pub = c.prompt("Clé publique SEC1 en hexadécimal (Entrée = clé de la session)")
    if raw_pub:
        try:
            q = ecdsa.public_key_from_bytes(bytes.fromhex(raw_pub))
        except (ValueError, ecdsa.ECDSAError) as exc:
            c.error(f"Clé publique rejetée : {exc}")
            return
    c.say("=> " + verdict(ecdsa.verify(q, msg, sig)))


# --- Signature et vérification Ed25519 ----------------------------------------------------------------------------------

def mode_eddsa_sign_verify(app):
    c = app.console
    while True:
        choice = c.menu("SIGNATURE ET VÉRIFICATION Ed25519", ["Signer un message", "Vérifier une signature"])
        if choice == 0:
            return
        (_eddsa_sign if choice == 1 else _eddsa_verify)(app)
        c.pause()


def _eddsa_sign(app):
    c = app.console
    if not app.ab["ed_keys"]:
        c.say("Aucune clé en mémoire : génération d'une paire aléatoire.")
        _set_eddsa_keys(app, eddsa.generate_secret_key())
    c.section("Signature Ed25519")
    msg = c.prompt("Message à signer", "Bonjour Ed25519")
    secret, _ = app.ab["ed_keys"]
    sig = eddsa.sign(secret, msg)
    app.ab["ed_sig"], app.ab["ed_msg"] = sig, msg
    c.say(f"R (32 octets)   : {sig[:32].hex()}")
    c.say(f"S (32 octets)   : {sig[32:].hex()}")
    c.say(f"Signature R||S  : {sig.hex()}  (64 octets)")
    c.say("Nonce r         : déterministe (SHA-512 du préfixe et du message), masqué (menu Paramètres, « Afficher temporairement les clés privées »)")


def _eddsa_verify(app):
    c = app.console
    if not (app.ab["ed_keys"] and app.ab["ed_sig"]):
        c.error("Aucune signature en mémoire : signez d'abord un message.")
        return
    c.section("Vérification Ed25519")
    c.say(f"Message signé : {app.ab['ed_msg']!r}")
    msg = c.prompt("Message à vérifier (modifiez-le pour tester le rejet)", app.ab["ed_msg"])
    sig = app.ab["ed_sig"]
    raw = c.prompt("Signature R||S de 128 caractères hexadécimaux (Entrée = signature de la session)")
    if raw:
        try:
            sig = bytes.fromhex(raw)
        except ValueError:
            c.error("Signature illisible : hexadécimal invalide.")
            return
    elif c.confirm("Falsifier la signature en inversant un bit ?"):
        sig = flip_one_bit(sig)
        c.say("Un bit de S a été inversé.")
    pub = app.ab["ed_keys"][1]
    raw_pub = c.prompt("Clé publique de 64 caractères hexadécimaux (Entrée = clé de la session)")
    if raw_pub:
        try:
            pub = bytes.fromhex(raw_pub)
        except ValueError:
            c.error("Clé publique illisible : hexadécimal invalide.")
            return
    c.say("=> " + verdict(eddsa.verify(pub, msg, sig)))


# --- Entrées directes du sous-menu « Algorithmes cryptographiques » (ancienne organisation 2 à 9) -------------------------
# Elles réutilisent les fonctions existantes (_set_*_keys, _*_sign, _*_verify) sans modifier ni la génération, ni la
# signature, ni la vérification. Les clés privées restent masquées : saisie par getpass, jamais affichées.

def ecdsa_generate(app):
    """Génération d'une paire ECDSA : clé privée facultative (saisie masquée) ; Entrée = génération aléatoire."""
    c = app.console
    c.title("GÉNÉRATION D'UNE PAIRE DE CLÉS ECDSA (secp256k1)")
    raw = c.ask_secret("Clé privée ECDSA (64 caractères hexadécimaux, saisie masquée ; Entrée = génération aléatoire) ")
    if not raw:
        _set_ecdsa_keys(app, ecdsa.generate_private_key())
    else:
        try:
            _set_ecdsa_keys(app, parse_private_key("ECDSA", raw))
        except (KeyImportError, ecdsa.ECDSAError) as exc:
            c.error(f"Clé privée invalide : {exc}")          # le message ne contient jamais la saisie
    c.pause()


def eddsa_generate(app):
    """Génération d'une paire Ed25519 : graine facultative (saisie masquée) ; Entrée = génération aléatoire."""
    c = app.console
    c.title("GÉNÉRATION D'UNE PAIRE DE CLÉS Ed25519")
    raw = c.ask_secret("Graine Ed25519 (64 caractères hexadécimaux, saisie masquée ; Entrée = génération aléatoire) ")
    if not raw:
        _set_eddsa_keys(app, eddsa.generate_secret_key())
    else:
        try:
            _set_eddsa_keys(app, parse_private_key("EdDSA", raw))
        except (KeyImportError, eddsa.EdDSAError) as exc:
            c.error(f"Graine invalide : {exc}")
    c.pause()


def _then_pause(func):
    def run(app):
        func(app)
        app.console.pause()
    run.__name__ = func.__name__.lstrip("_") + "_menu"
    return run


ecdsa_sign_menu = _then_pause(_ecdsa_sign)
ecdsa_verify_menu = _then_pause(_ecdsa_verify)
eddsa_sign_menu = _then_pause(_eddsa_sign)
eddsa_verify_menu = _then_pause(_eddsa_verify)


# --- Option 6 : comparaison avec les bibliothèques de référence -------------------------------------------------------------

def mode_compare(app):
    c = app.console
    c.title("IMPLÉMENTATIONS PÉDAGOGIQUES vs BIBLIOTHÈQUE `cryptography`")
    c.section("Conformité (signatures et clés échangées entre les deux implémentations)")
    checks = benchmark.compare_implementations()
    for name, ok in checks:
        c.say(f"[{'OK' if ok else 'ÉCHEC'}] {name}")
    c.say(f"\n{sum(ok for _, ok in checks)}/{len(checks)} contrôles réussis.")
    c.section("Tailles en octets")
    c.table(["Implémentation (format de signature)", "Clé publique", "Signature"],
            [[name, pub, sig] for name, pub, sig in benchmark.compare_sizes()])
    c.say("Les signatures DER ont une taille variable (le plus souvent 70 à 72 octets) ; la blockchain stocke "
          "toujours le format brut r||s (64 octets) pour ECDSA.")
    c.say("Les temps d'exécution sont mesurés dans la partie E (menu Performances).")
    c.pause()
