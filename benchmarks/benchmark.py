"""
Benchmarks et comparaison : implémentations pédagogiques vs bibliothèque `cryptography`.

Usage :
    python benchmarks/benchmark.py              # mesure complète
    python benchmarks/benchmark.py --fast       # mesure rapide (moins de répétitions)
    python benchmarks/benchmark.py --repeat 100 # nombre de répétitions du from scratch

Méthode : pour chaque opération, une exécution d'échauffement (non comptée) puis N
répétitions chronométrées avec ``time.perf_counter``. On rapporte la moyenne, la médiane,
l'écart-type et le minimum. Les clés et le message sont fixés pendant la mesure de la
signature et de la vérification ; seule la génération de clés tire une nouvelle clé à chaque
répétition.

Les résultats dépendent de la machine. Les implémentations Python pédagogiques ne sont
optimisées ni pour la sécurité ni pour les performances.
"""

import os
import statistics
import sys
import time
from collections import Counter

# Permet l'exécution directe (python benchmarks/benchmark.py) depuis n'importe quel dossier.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_layer import ecdsa as s_ecdsa, eddsa as s_eddsa, elliptic_curve as ec  # noqa: E402
from crypto_layer import modular_arithmetic as ma  # noqa: E402
from reference import ecdsa_reference as r_ecdsa, eddsa_reference as r_eddsa  # noqa: E402

MESSAGE = b"Message de test pour le benchmark des signatures numeriques"

DEFAULT_REPEAT_SCRATCH = 30
DEFAULT_REPEAT_REFERENCE = 1000
FAST_REPEAT_SCRATCH = 5
FAST_REPEAT_REFERENCE = 100


# --- Mesure ----------------------------------------------------------------------------------

def measure(func, repeat, warmup=1):
    """Exécute ``func`` (``warmup`` fois non comptées, puis ``repeat`` fois) et retourne les statistiques en ms."""
    for _ in range(warmup):
        func()
    samples = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        func()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "mean": statistics.mean(samples),
        "median": statistics.median(samples),
        "stdev": statistics.stdev(samples) if len(samples) > 1 else 0.0,
        "min": min(samples),
        "n": repeat,
    }


def bench_ecdsa_scratch(repeat):
    d, q = s_ecdsa.generate_keypair()
    sig = s_ecdsa.sign(d, MESSAGE)
    return {
        "name": "ECDSA from scratch", "family": "ECDSA", "kind": "scratch",
        "keygen": measure(s_ecdsa.generate_keypair, repeat),
        "sign": measure(lambda: s_ecdsa.sign(d, MESSAGE), repeat),
        "verify": measure(lambda: s_ecdsa.verify(q, MESSAGE, sig), repeat),
        "pub_size": len(s_ecdsa.public_key_to_bytes(q, compressed=True)),
        "sig_size": len(s_ecdsa.signature_to_bytes(sig)),
    }


def bench_ecdsa_reference(repeat):
    priv, pub = r_ecdsa.generate_keypair()
    sig = r_ecdsa.sign(priv, MESSAGE)
    return {
        "name": "ECDSA bibliothèque", "family": "ECDSA", "kind": "reference",
        "keygen": measure(r_ecdsa.generate_keypair, repeat),
        "sign": measure(lambda: r_ecdsa.sign(priv, MESSAGE), repeat),
        "verify": measure(lambda: r_ecdsa.verify(pub, MESSAGE, sig), repeat),
        "pub_size": len(r_ecdsa.public_key_to_bytes(pub, compressed=True)),
        "sig_size": len(sig),     # DER : taille variable (le plus souvent 70 à 72 octets)
    }


def bench_eddsa_scratch(repeat):
    secret, pub = s_eddsa.generate_keypair()
    sig = s_eddsa.sign(secret, MESSAGE)
    return {
        "name": "Ed25519 from scratch", "family": "Ed25519", "kind": "scratch",
        "keygen": measure(s_eddsa.generate_keypair, repeat),
        "sign": measure(lambda: s_eddsa.sign(secret, MESSAGE), repeat),
        "verify": measure(lambda: s_eddsa.verify(pub, MESSAGE, sig), repeat),
        "pub_size": len(pub),
        "sig_size": len(sig),
    }


def bench_eddsa_reference(repeat):
    priv, pub = r_eddsa.generate_keypair()
    sig = r_eddsa.sign(priv, MESSAGE)
    return {
        "name": "Ed25519 bibliothèque", "family": "Ed25519", "kind": "reference",
        "keygen": measure(r_eddsa.generate_keypair, repeat),
        "sign": measure(lambda: r_eddsa.sign(priv, MESSAGE), repeat),
        "verify": measure(lambda: r_eddsa.verify(pub, MESSAGE, sig), repeat),
        "pub_size": len(r_eddsa.public_key_to_raw(pub)),
        "sig_size": len(sig),
    }


def run_all(repeat_scratch=DEFAULT_REPEAT_SCRATCH, repeat_reference=DEFAULT_REPEAT_REFERENCE):
    """Exécute les 4 benchmarks et retourne la liste des résultats (ordre fixe)."""
    return [
        bench_ecdsa_scratch(repeat_scratch),
        bench_ecdsa_reference(repeat_reference),
        bench_eddsa_scratch(repeat_scratch),
        bench_eddsa_reference(repeat_reference),
    ]


def bench_primitives(repeat=30):
    """
    Temps des briques de base du from scratch (en ms), utiles pour expliquer les écarts :
    inversion modulaire, addition de deux points, multiplication scalaire.
    """
    p1 = ec.scalar_mult(123456789, ec.G)
    p2 = ec.scalar_mult(987654321, ec.G)
    e1 = s_eddsa.scalar_mult(123456789, s_eddsa.B)
    e2 = s_eddsa.scalar_mult(987654321, s_eddsa.B)
    k_ec = ec.N - 12345
    k_ed = s_eddsa.L - 12345
    n_fast = max(repeat * 50, 500)
    return {
        "mod_inv (256 bits)": measure(lambda: ma.mod_inv(p1[0], ec.P), n_fast),
        "secp256k1 : addition affine": measure(lambda: ec.point_add(p1, p2), n_fast),
        "Ed25519 : addition étendue": measure(lambda: s_eddsa.point_add(e1, e2), n_fast),
        "secp256k1 : k·G (k ~ 256 bits)": measure(lambda: ec.scalar_mult(k_ec, ec.G), repeat),
        "Ed25519 : k·B (k ~ 253 bits)": measure(lambda: s_eddsa.scalar_mult(k_ed, s_eddsa.B), repeat),
    }


# --- Tailles --------------------------------------------------------------------------------------

def compare_sizes():
    """Retourne [(nom, taille clé publique, taille signature)] pour les 4 implémentations."""
    d, q = s_ecdsa.generate_keypair()
    priv, pub = r_ecdsa.generate_keypair()
    secret, epub = s_eddsa.generate_keypair()
    rpriv, rpub = r_eddsa.generate_keypair()
    return [
        ("ECDSA from scratch (r||s)", len(s_ecdsa.public_key_to_bytes(q)),
         len(s_ecdsa.signature_to_bytes(s_ecdsa.sign(d, MESSAGE)))),
        ("ECDSA from scratch (DER)", len(s_ecdsa.public_key_to_bytes(q)),
         len(s_ecdsa.signature_to_der(s_ecdsa.sign(d, MESSAGE)))),
        ("ECDSA bibliothèque (DER)", len(r_ecdsa.public_key_to_bytes(pub)),
         len(r_ecdsa.sign(priv, MESSAGE))),
        ("Ed25519 from scratch", len(epub), len(s_eddsa.sign(secret, MESSAGE))),
        ("Ed25519 bibliothèque", len(r_eddsa.public_key_to_raw(rpub)),
         len(r_eddsa.sign(rpriv, MESSAGE))),
    ]


def der_size_distribution(samples_reference=2000, samples_scratch=100):
    """
    Distribution réelle des tailles de signature DER ECDSA : {"bibliothèque": Counter, "scratch": Counter}.
    La taille varie parce que DER encode r et s comme entiers de longueur minimale, avec un
    octet 00 supplémentaire lorsque le bit de poids fort vaut 1.
    """
    priv, _ = r_ecdsa.generate_keypair()
    lib = Counter(len(r_ecdsa.sign(priv, f"m{i}")) for i in range(samples_reference))
    d, _ = s_ecdsa.generate_keypair()
    scratch = Counter(len(s_ecdsa.signature_to_der(s_ecdsa.sign(d, f"m{i}")))
                      for i in range(samples_scratch))
    return {"bibliothèque": lib, "scratch (low-S)": scratch}


# --- Comparaison de conformité -----------------------------------------------------------------------

def compare_implementations():
    """
    Compare la conformité des deux implémentations (on ne demande pas l'égalité des signatures
    ECDSA, qui dépend du nonce ; Ed25519 étant déterministe, l'égalité est en revanche testée).
    Retourne une liste de tuples (description, résultat booléen).
    """
    checks = []
    msg = b"message de comparaison"

    # --- ECDSA ---
    d, q = s_ecdsa.generate_keypair()
    sig = s_ecdsa.sign(d, msg)
    ref_pub = r_ecdsa.public_key_from_point(*q)
    checks.append(("ECDSA : signature scratch vérifiée par la bibliothèque",
                   r_ecdsa.verify(ref_pub, msg, s_ecdsa.signature_to_der(sig))))
    priv, pub = r_ecdsa.generate_keypair()
    nums = pub.public_numbers()
    lib_sig = r_ecdsa.sign(priv, msg)
    checks.append(("ECDSA : signature bibliothèque vérifiée par scratch (DER lu par notre décodeur)",
                   s_ecdsa.verify((nums.x, nums.y), msg, s_ecdsa.signature_from_der(lib_sig))))
    ref_priv = r_ecdsa.private_key_from_int(d)
    n_ref = ref_priv.public_key().public_numbers()
    checks.append(("ECDSA : même clé publique pour une même clé privée", (n_ref.x, n_ref.y) == q))
    checks.append(("ECDSA : encodage DER scratch identique à celui de la bibliothèque",
                   r_ecdsa.der_to_rs(s_ecdsa.signature_to_der(sig)) == sig))
    if r_ecdsa.supports_deterministic_signing():
        ref_sig = r_ecdsa.der_to_rs(r_ecdsa.sign(ref_priv, msg, deterministic=True))
        own_sig = s_ecdsa.sign(d, msg, low_s=False)
        checks.append(("ECDSA : (r, s) RFC 6979 identique à la bibliothèque (nonce déterministe)",
                       ref_sig == own_sig))
    checks.append(("ECDSA : message modifié rejeté (scratch et bibliothèque)",
                   not s_ecdsa.verify(q, msg + b"!", sig)
                   and not r_ecdsa.verify(ref_pub, msg + b"!", s_ecdsa.signature_to_der(sig))))
    _, other_q = s_ecdsa.generate_keypair()
    checks.append(("ECDSA : mauvaise clé publique rejetée (scratch et bibliothèque)",
                   not s_ecdsa.verify(other_q, msg, sig)
                   and not r_ecdsa.verify(r_ecdsa.public_key_from_point(*other_q), msg,
                                          s_ecdsa.signature_to_der(sig))))
    try:
        r_ecdsa.public_key_from_point(q[0], (q[1] + 1) % ec.P)
        lib_rejects_bad_point = False
    except ValueError:
        lib_rejects_bad_point = True
    checks.append(("ECDSA : point hors courbe rejeté (scratch et bibliothèque)",
                   lib_rejects_bad_point and not s_ecdsa.is_valid_public_key((q[0], (q[1] + 1) % ec.P))))

    # --- Ed25519 ---
    secret, pub_s = s_eddsa.generate_keypair()
    sig_e = s_eddsa.sign(secret, msg)
    ref_ed = r_eddsa.private_key_from_seed(secret)
    checks.append(("Ed25519 : même clé publique pour une même graine",
                   r_eddsa.public_key_to_raw(ref_ed.public_key()) == pub_s))
    checks.append(("Ed25519 : signature scratch vérifiée par la bibliothèque",
                   r_eddsa.verify(r_eddsa.public_key_from_raw(pub_s), msg, sig_e)))
    checks.append(("Ed25519 : signature scratch identique à celle de la bibliothèque (déterministe)",
                   r_eddsa.sign(ref_ed, msg) == sig_e))
    checks.append(("Ed25519 : signature bibliothèque vérifiée par scratch",
                   s_eddsa.verify(pub_s, msg, r_eddsa.sign(ref_ed, msg))))
    checks.append(("Ed25519 : message modifié rejeté (scratch et bibliothèque)",
                   not s_eddsa.verify(pub_s, msg + b"!", sig_e)
                   and not r_eddsa.verify(r_eddsa.public_key_from_raw(pub_s), msg + b"!", sig_e)))
    other_pub = s_eddsa.generate_keypair()[1]
    checks.append(("Ed25519 : mauvaise clé publique rejetée (scratch et bibliothèque)",
                   not s_eddsa.verify(other_pub, msg, sig_e)
                   and not r_eddsa.verify(r_eddsa.public_key_from_raw(other_pub), msg, sig_e)))
    S = int.from_bytes(sig_e[32:], "little")
    malleable = sig_e[:32] + (S + s_eddsa.L).to_bytes(32, "little")
    checks.append(("Ed25519 : signature malléable (S + L) rejetée (scratch et bibliothèque)",
                   not s_eddsa.verify(pub_s, msg, malleable)
                   and not r_eddsa.verify(r_eddsa.public_key_from_raw(pub_s), msg, malleable)))
    return checks


# --- Présentation ---------------------------------------------------------------------------------------

def _table(headers, rows):
    """Tableau texte aligné (première colonne à gauche, les autres à droite)."""
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]
    line = "+-" + "-+-".join("-" * w for w in widths) + "-+"

    def fmt(cells):
        return "| " + " | ".join(c.ljust(w) if i == 0 else c.rjust(w)
                                  for i, (c, w) in enumerate(zip(cells, widths))) + " |"
    return "\n".join([line, fmt(headers), line] + [fmt(r) for r in rows] + [line])


def _fmt_ms(value):
    return f"{value:.3f}" if value < 100 else f"{value:.1f}"


def format_table(results):
    """Tableau principal : temps moyens (ms) et tailles (octets)."""
    headers = ["Implémentation", "KeyGen (ms)", "Signature (ms)", "Vérif. (ms)",
               "Clé publ. (o)", "Signature (o)", "Répét."]
    rows = [[r["name"], _fmt_ms(r["keygen"]["mean"]), _fmt_ms(r["sign"]["mean"]),
             _fmt_ms(r["verify"]["mean"]), str(r["pub_size"]), str(r["sig_size"]),
             str(r["sign"]["n"])] for r in results]
    return _table(headers, rows)


def format_details(results):
    """Tableau détaillé : moyenne / médiane / écart-type / minimum pour chaque opération."""
    headers = ["Implémentation", "Opération", "Moyenne", "Médiane", "Écart-type", "Minimum"]
    rows = []
    for r in results:
        for key, label in (("keygen", "KeyGen"), ("sign", "Signature"), ("verify", "Vérif.")):
            s = r[key]
            rows.append([r["name"], label, _fmt_ms(s["mean"]), _fmt_ms(s["median"]),
                         _fmt_ms(s["stdev"]), _fmt_ms(s["min"])])
    return _table(headers, rows) + "\n(valeurs en millisecondes)"


def format_ratios(results):
    """Rapports de performance from scratch / bibliothèque (moyennes)."""
    by_key = {(r["family"], r["kind"]): r for r in results}
    headers = ["Algorithme", "KeyGen", "Signature", "Vérification"]
    rows = []
    for family in ("ECDSA", "Ed25519"):
        s, ref = by_key[(family, "scratch")], by_key[(family, "reference")]
        rows.append([family] + [f"x{s[k]['mean'] / ref[k]['mean']:.0f} plus lent"
                                for k in ("keygen", "sign", "verify")])
    ecdsa_s, ed_s = by_key[("ECDSA", "scratch")], by_key[("Ed25519", "scratch")]
    def _ed_vs_ecdsa(k):
        ratio = ecdsa_s[k]["mean"] / ed_s[k]["mean"]       # > 1 : Ed25519 plus rapide
        return f"x{ratio:.1f} plus rapide" if ratio >= 1 else f"x{1 / ratio:.1f} plus lent"
    rows.append(["Ed25519 vs ECDSA (scratch)"] + [_ed_vs_ecdsa(k) for k in ("keygen", "sign", "verify")])
    return _table(headers, rows)


def format_primitives(prims):
    headers = ["Brique du from scratch", "Moyenne (ms)", "Répét."]
    rows = [[name, _fmt_ms(s["mean"]) if s["mean"] >= 0.001 else f"{s['mean']:.5f}", str(s["n"])]
            for name, s in prims.items()]
    return _table(headers, rows)


def format_der_distribution(dist):
    lines = []
    for name, counter in dist.items():
        total = sum(counter.values())
        parts = ", ".join(f"{size} o : {100 * count / total:.0f} %"
                          for size, count in sorted(counter.items()))
        lines.append(f"  - {name} ({total} signatures) : {parts}")
    return "\n".join(lines)


NOTES = """Notes de lecture
 - Les résultats dépendent de la machine (processeur, charge, version de Python) et varient d'une
   exécution à l'autre ; seuls les ordres de grandeur et les rapports sont significatifs.
 - Les implémentations Python « from scratch » sont pédagogiques : elles ne sont optimisées ni
   pour la sécurité (pas de temps constant) ni pour les performances.

Pourquoi le from scratch est beaucoup plus lent que la bibliothèque
 - `cryptography` appelle OpenSSL (C et assembleur optimisés, tables précalculées pour le point de
   base, arithmétique de corps spécialisée) ; notre code fait de l'arithmétique d'entiers Python.
 - Optimisations du from scratch : ECDSA/secp256k1 utilise des coordonnées jacobiennes (une seule
   inversion à la fin d'une multiplication, au lieu d'une par addition), une table précalculée des
   2^i·G pour k·G (génération de clé, signature) et l'astuce de Shamir pour u1·G + u2·Q (vérification).
   Ed25519 utilise des coordonnées étendues, une addition complète sans inversion, un doublement dédié
   et une table des 2^i·B. L'écart avec la bibliothèque reste grand (OpenSSL : C/assembleur).
 - Une signature ECDSA coûte 1 multiplication scalaire (k·G) ; une vérification combine les 2
   multiplications (u1·G et u2·Q) en une seule passe, donc elle coûte nettement moins que deux
   multiplications séparées, mais plus qu'une signature (la médiane est moins sensible au bruit).
 - La vérification Ed25519 scratch calcule 8·S·B, 8·R et 8·k·A (équation avec cofacteur, RFC 8032).

Formats et tailles des signatures
 - Ed25519 : R || S, toujours 64 octets ; clé publique 32 octets.
 - ECDSA brut (r || s) : toujours 64 octets. ECDSA DER (ASN.1, format de la bibliothèque et de
   X.509/TLS) : taille variable, car r et s sont encodés comme entiers minimaux avec un octet 00
   de signe si le bit de poids fort vaut 1 : le plus souvent 70 à 72 octets pour secp256k1 (parfois
   69). Avec la normalisation low-S, s < n/2 n'a jamais besoin de l'octet 00 : le from scratch
   produit donc au plus 71 octets, alors que la bibliothèque (sans low-S) peut atteindre 72.
 - Clé publique ECDSA : 33 octets (SEC1 compressé) ou 65 octets (non compressé)."""


def print_report(results, primitives=None, der_dist=None):
    """Affiche le rapport complet (tableaux + notes)."""
    print(format_table(results))
    print("\nDétail statistique :")
    print(format_details(results))
    print("\nRapport from scratch / bibliothèque :")
    print(format_ratios(results))
    if primitives:
        print("\nBriques de base du from scratch :")
        print(format_primitives(primitives))
    if der_dist:
        print("\nTailles réelles des signatures ECDSA DER (mesurées) :")
        print(format_der_distribution(der_dist))
    print("\n" + NOTES)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    fast = "--fast" in argv
    repeat_s, repeat_r = ((FAST_REPEAT_SCRATCH, FAST_REPEAT_REFERENCE) if fast
                          else (DEFAULT_REPEAT_SCRATCH, DEFAULT_REPEAT_REFERENCE))
    if "--repeat" in argv:
        repeat_s = int(argv[argv.index("--repeat") + 1])
    print(f"Benchmark ({'rapide' if fast else 'complet'}) : {repeat_s} répétitions pour le "
          f"from scratch, {repeat_r} pour la bibliothèque. Patientez...\n")
    results = run_all(repeat_s, repeat_r)
    prims = bench_primitives(max(5, repeat_s // 2))
    dist = der_size_distribution(500 if fast else 2000, 30 if fast else 100)
    print_report(results, prims, dist)


if __name__ == "__main__":
    main()
