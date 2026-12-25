"""
Partie E : évaluation des performances ECDSA / EdDSA (protocole expérimental corrigé).

Principes méthodologiques :
  * Toutes les valeurs sont MESURÉES à l'exécution (rien n'est écrit en dur, rien n'est ajusté).
  * Les primitives (KeyGen / Sign / Verify) sont mesurées séparément (``benchmarks.benchmark``) : on n'additionne jamais.
  * Le débit de validation mesure uniquement ``Blockchain.validate_chain()`` sur une chaîne Genesis + 1 bloc DÉJÀ
    construite : génération de clés, création/signature des transactions et minage sont exclus du temps mesuré.
    La validation comprend : chaînage, hash, difficulté/PoW, racine de Merkle, signature de chaque transaction,
    nonces, soldes, doublons, allocations du Genesis.
  * Les trois scénarios (ECDSA seul, EdDSA seul, mixte) ont le même nombre de transactions, 2 expéditeurs, mêmes
    montants/destinataire/structure de nonces, et chacun vérifie EXACTEMENT une signature par transaction
    (contrôlé par comptage des appels à ``verify_signature``, hors mesure).
  * Échauffement, plusieurs tours, ORDRE ALÉATOIRE des scénarios à chaque tour (pas d'avantage d'ordre),
    ramasse-miettes désactivé pendant la mesure, médiane + moyenne + écart-type, valeurs aberrantes signalées
    (règle de Tukey) mais jamais supprimées.
"""

import datetime
import gc
import platform
import random
import statistics
import sys
import time

from benchmarks import benchmark as bench
from blockchain import Blockchain, Transaction, Wallet
from blockchain.signatures import ECDSA, EDDSA

PROFILES = {
    "rapide": {"n_tx": 10, "warmup": 2, "rounds": 7, "repeat_scratch": bench.FAST_REPEAT_SCRATCH,
               "repeat_reference": bench.FAST_REPEAT_REFERENCE},
    "complet": {"n_tx": 20, "warmup": 3, "rounds": 15, "repeat_scratch": bench.DEFAULT_REPEAT_SCRATCH,
                "repeat_reference": bench.DEFAULT_REPEAT_REFERENCE},
}
SCENARIOS = ["ECDSA seul", "EdDSA seul", "Mixte ECDSA + EdDSA"]
COHERENCE_TOLERANCE = 0.25      # écart relatif toléré entre T(mixte) et la moyenne de T(ECDSA) et T(EdDSA)
CV_WARNING = 0.15               # coefficient de variation au-delà duquel la mesure est jugée instable


# --- Utilitaires ------------------------------------------------------------------------------------------------

def bar_chart(items, width=40, unit=""):
    """Graphique en barres horizontales en texte : ``items`` = [(libellé, valeur)]."""
    top = max((v for _, v in items), default=0) or 1
    label_w = max((len(label) for label, _ in items), default=0)
    lines = []
    for label, value in items:
        bar = "#" * max(1, round(width * value / top)) if value > 0 else ""
        lines.append(f"  {label:<{label_w}} | {bar} {value:.3f} {unit}".rstrip())
    return "\n".join(lines)


def environment_info(profile_name, profile):
    """Contexte de mesure à afficher avec tout résultat."""
    try:
        import cryptography
        crypto_version = cryptography.__version__
    except ImportError:
        crypto_version = "non installé"
    return {"python": platform.python_version(), "os": f"{platform.system()} {platform.release()}",
            "machine": platform.machine(), "cryptography": crypto_version, "profile": profile_name,
            "n_tx": profile["n_tx"], "rounds": profile["rounds"], "warmup": profile["warmup"],
            "repeat_scratch": profile["repeat_scratch"], "repeat_reference": profile["repeat_reference"],
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}


def describe_statistics(samples):
    """Statistiques d'un échantillon (mêmes unités que l'entrée) ; valeurs aberrantes signalées, JAMAIS supprimées."""
    n = len(samples)
    if n == 0:
        raise ValueError("échantillon vide")
    ordered = sorted(samples)
    mean = statistics.mean(samples)
    stdev = statistics.stdev(samples) if n > 1 else 0.0
    if n >= 4:
        q1, _, q3 = statistics.quantiles(ordered, n=4)
        iqr = q3 - q1
        low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
        outliers = [i for i, v in enumerate(samples) if v < low or v > high]
    else:
        outliers = []
    return {"n": n, "mean": mean, "median": statistics.median(samples), "stdev": stdev, "min": ordered[0],
            "max": ordered[-1], "cv": stdev / mean if mean else 0.0, "outliers": outliers}


# --- Tailles ---------------------------------------------------------------------------------------------------------

def key_and_signature_sizes():
    """Tailles réelles (octets) au format de la blockchain : [(algorithme, clé privée, clé publique, signature)]."""
    rows = []
    for algo in (ECDSA, EDDSA):
        wallet = Wallet(algo)
        tx = wallet.create_transaction(Wallet(EDDSA).address, 1, 0)
        private = wallet._private_key
        rows.append((algo, 32 if isinstance(private, int) else len(private),
                     len(wallet.public_key_hex) // 2, len(tx.signature) // 2))
    return rows


def size_table():
    """Tailles avec FORMAT explicite (jamais de comparaison DER / brut sans le dire)."""
    sizes = {r[0]: r for r in key_and_signature_sizes()}
    ec, ed = sizes[ECDSA], sizes[EDDSA]
    der = bench.der_size_distribution(samples_reference=200, samples_scratch=100)["scratch (low-S)"]
    der_text = f"{min(der)}–{max(der)} (variable, mesuré)"
    return [["ECDSA", "clé privée", "scalaire brut", ec[1]],
            ["ECDSA", "clé publique", "point compressé (blockchain)", ec[2]],
            ["ECDSA", "signature", "r||s brut (blockchain)", ec[3]],
            ["ECDSA", "signature", "DER (autre format, non utilisé par la chaîne)", der_text],
            ["Ed25519", "clé privée", "graine brute", ed[1]],
            ["Ed25519", "clé publique", "point compressé", ed[2]],
            ["Ed25519", "signature", "R||S brut (blockchain)", ed[3]]]


# --- Scénarios de validation ---------------------------------------------------------------------------------------

def build_scenario(kinds, n_tx):
    """
    Chaîne Genesis + 1 bloc de ``n_tx`` transactions. ``kinds`` : types des 2 expéditeurs. Répartition égale
    entre les expéditeurs, montant 1, même destinataire, nonces 0..n/2-1 par expéditeur.
    """
    if len(kinds) != 2 or n_tx % 2:
        raise ValueError("2 expéditeurs et un nombre pair de transactions sont requis")
    senders = [Wallet(k) for k in kinds]
    recipient = Wallet(EDDSA).address
    chain = Blockchain({w.address: n_tx for w in senders}, difficulty=1)
    for nonce in range(n_tx // 2):
        for w in senders:
            chain.add_transaction(w.create_transaction(recipient, 1, nonce))
    chain.mine_pending_transactions()
    return chain


def build_scenarios(n_tx):
    return {"ECDSA seul": build_scenario([ECDSA, ECDSA], n_tx),
            "EdDSA seul": build_scenario([EDDSA, EDDSA], n_tx),
            "Mixte ECDSA + EdDSA": build_scenario([ECDSA, EDDSA], n_tx)}


def scenario_controls(chains, n_tx):
    """
    Contrôles d'équité HORS mesure : répartition des types de signatures et nombre d'appels à
    ``verify_signature`` pendant UNE validation (doit être n_tx pour chaque scénario).
    """
    original = Transaction.verify_signature
    controls = {}
    for name, chain in chains.items():
        txs = [t for b in chain.chain for t in b.transactions]
        counts = {"ECDSA": sum(t.signature_type == ECDSA for t in txs),
                  "EdDSA": sum(t.signature_type == EDDSA for t in txs)}
        calls = [0]

        def counting(self, _calls=calls):
            _calls[0] += 1
            return original(self)
        Transaction.verify_signature = counting
        try:
            chain.validate_chain()
        finally:
            Transaction.verify_signature = original
        controls[name] = {"n_tx": len(txs), "distribution": counts, "verify_calls": calls[0]}
    expected = {"ECDSA seul": {"ECDSA": n_tx, "EdDSA": 0}, "EdDSA seul": {"ECDSA": 0, "EdDSA": n_tx},
                "Mixte ECDSA + EdDSA": {"ECDSA": n_tx // 2, "EdDSA": n_tx // 2}}
    ok = all(c["n_tx"] == n_tx and c["verify_calls"] == n_tx and c["distribution"] == expected[name]
             for name, c in controls.items())
    return {"scenarios": controls, "ok": ok}


def measure_validation(chains, warmup, rounds, rng=None):
    """
    Mesure ``validate_chain`` : échauffement par scénario, puis ``rounds`` tours ; à chaque tour les scénarios
    sont validés dans un ORDRE ALÉATOIRE. Retourne {scénario: [temps en ms]} (échantillons bruts conservés).
    """
    rng = rng or random.Random()
    for chain in chains.values():
        for _ in range(warmup):
            chain.validate_chain()
    samples = {name: [] for name in chains}
    names = list(chains)
    was_enabled = gc.isenabled()
    try:
        for _ in range(rounds):
            rng.shuffle(names)
            for name in names:
                gc.collect()
                gc.disable()
                t0 = time.perf_counter()
                chains[name].validate_chain()
                elapsed = time.perf_counter() - t0
                if was_enabled:
                    gc.enable()
                samples[name].append(elapsed * 1000)
    finally:
        if was_enabled:
            gc.enable()
    return samples


def block_validation_throughput(profile_name="rapide", rng=None):
    """Protocole complet du débit de validation. Retourne un dictionnaire de résultats (tout est mesuré)."""
    profile = PROFILES[profile_name]
    n_tx = profile["n_tx"]
    chains = build_scenarios(n_tx)
    controls = scenario_controls(chains, n_tx)
    samples = measure_validation(chains, profile["warmup"], profile["rounds"], rng)
    stats = {name: describe_statistics(v) for name, v in samples.items()}
    for name, st in stats.items():
        st["tx_per_s_mean"] = n_tx / (st["mean"] / 1000)
        st["tx_per_s_median"] = n_tx / (st["median"] / 1000)
    ecdsa, eddsa, mixed = (stats[s]["median"] for s in SCENARIOS)
    expected = (ecdsa + eddsa) / 2
    deviation = abs(mixed - expected) / expected
    notes = []
    if not controls["ok"]:
        notes.append("Contrôle d'équité ÉCHOUÉ : les scénarios ne font pas le même travail, résultats non comparables.")
    if deviation > COHERENCE_TOLERANCE:
        notes.append(f"Incohérence : le temps du scénario mixte ({mixed:.1f} ms) s'écarte de {deviation:.0%} de la "
                     f"moyenne attendue ({expected:.1f} ms). Mesure probablement perturbée (charge, fréquence CPU) : "
                     "relancer sur une machine au repos.")
    for name, st in stats.items():
        if st["cv"] > CV_WARNING:
            notes.append(f"{name} : mesure instable (écart-type = {st['cv']:.0%} de la moyenne).")
        if st["outliers"]:
            notes.append(f"{name} : {len(st['outliers'])} valeur(s) aberrante(s) signalée(s) (conservées dans les "
                         "statistiques).")
    return {"environment": environment_info(profile_name, profile), "controls": controls, "samples": samples,
            "stats": stats, "expected_mixed_median": expected, "mixed_deviation": deviation, "notes": notes}


def conclusions(result):
    """Conclusions automatiques PRUDENTES, calculées à partir des mesures de cette exécution seulement."""
    st = result["stats"]
    ecdsa, eddsa = st["ECDSA seul"]["median"], st["EdDSA seul"]["median"]
    lines = []
    if result["controls"]["ok"] and not any("incohérence" in n.lower() for n in result["notes"]):
        faster, slower, ratio = (("EdDSA", "ECDSA", ecdsa / eddsa) if eddsa < ecdsa
                                 else ("ECDSA", "EdDSA", eddsa / ecdsa))
        lines.append(f"Sur cette machine et dans cette exécution, la validation du bloc {faster} seul est environ "
                     f"{ratio:.1f} fois plus rapide que {slower} seul (médianes).")
        lines.append("Le temps du scénario mixte se situe entre les deux, comme attendu (chaque signature est "
                     "vérifiée une fois).")
    else:
        lines.append("Les contrôles de cohérence ne sont pas tous satisfaits : aucune conclusion de comparaison "
                     "n'est tirée de cette exécution.")
    lines.append("Ces résultats concernent une implémentation Python pédagogique, sur une seule machine : ils ne "
                 "prouvent pas une supériorité universelle d'un algorithme. Répéter les mesures sur d'autres machines.")
    return lines


# --- Affichage ---------------------------------------------------------------------------------------------------------

def show_environment(console, env):
    console.section("Environnement de mesure")
    console.say(f"  Date : {env['date']}   Python : {env['python']}   Système : {env['os']} ({env['machine']})\n"
                f"  Bibliothèque cryptography : {env['cryptography']}   Profil : {env['profile']}\n"
                f"  Transactions par bloc : {env['n_tx']}   Tours : {env['rounds']}   Échauffement : {env['warmup']}\n"
                f"  Répétitions primitives : {env['repeat_scratch']} (Python pédagogique), "
                f"{env['repeat_reference']} (bibliothèque)")


def show_throughput(console, result):
    env = result["environment"]
    n_tx = env["n_tx"]
    console.section(f"Débit de validation d'un bloc de {n_tx} transactions")
    console.say("Mesuré : Blockchain.validate_chain() (chaînage, hash, PoW, Merkle, signatures, nonces, soldes) "
                "sur une chaîne déjà construite.\nExclus : génération de clés, création des transactions, minage.\n"
                "Ordre des scénarios tiré au hasard à chaque tour ; échauffement effectué.")
    ctl = result["controls"]
    console.say("\nContrôles d'équité (hors mesure) : " + ("RÉUSSIS" if ctl["ok"] else "ÉCHOUÉS"))
    console.table(["Scénario", "Transactions", "ECDSA", "EdDSA", "Appels verify"],
                  [[n, c["n_tx"], c["distribution"]["ECDSA"], c["distribution"]["EdDSA"], c["verify_calls"]]
                   for n, c in ctl["scenarios"].items()])
    st = result["stats"]
    console.table(["Scénario", "Moyenne ms", "Médiane ms", "Écart-type", "Min", "Max", "tx/s (médiane)", "Aberrantes"],
                  [[n, f"{s['mean']:.1f}", f"{s['median']:.1f}", f"{s['stdev']:.1f}", f"{s['min']:.1f}",
                    f"{s['max']:.1f}", f"{s['tx_per_s_median']:.1f}", len(s["outliers"])] for n, s in st.items()])
    console.say("Temps individuels (ms) : ")
    for n, v in result["samples"].items():
        console.say(f"  {n:<22} " + " ".join(f"{x:.0f}" for x in v))
    console.say("\nDébit (tx/s, médiane) :")
    console.say(bar_chart([(n, s["tx_per_s_median"]) for n, s in st.items()], unit="tx/s"))
    console.say(f"\nContrôle de cohérence : médiane mixte attendue ≈ {result['expected_mixed_median']:.1f} ms "
                f"(écart observé {result['mixed_deviation']:.0%}).")
    for note in result["notes"]:
        console.error(note)
    console.section("Conclusions automatiques (prudentes)")
    for line in conclusions(result):
        console.say("  - " + line)


def show_sizes(console):
    console.section("Tailles des clés et signatures (octets), format indiqué")
    console.table(["Algorithme", "Élément", "Format", "Taille"], size_table())
    console.say("Ne comparer que des formats identiques : r||s brut (64) et DER (variable) ne sont pas comparables.")


def show_primitives(console, profile_name):
    profile = PROFILES[profile_name]
    show_environment(console, environment_info(profile_name, profile))
    console.say("\nProtocole : KeyGen, Sign et Verify mesurés SÉPARÉMENT, échauffement, moyenne et écart-type. "
                f"Le nombre de répétitions diffère ({profile['repeat_scratch']} pour le Python pédagogique, "
                f"{profile['repeat_reference']} pour la bibliothèque) car l'implémentation Python est bien plus lente.")
    results = bench.run_all(profile["repeat_scratch"], profile["repeat_reference"])
    console.section("Primitives (ms)")
    console.say(bench.format_table(results))
    console.section("Rapports")
    console.say(bench.format_ratios(results))
    for op, label in (("keygen", "Génération de clés"), ("sign", "Signature"), ("verify", "Vérification")):
        console.section(f"Graphique : {label} (ms, moyenne)")
        console.say(bar_chart([(r["name"], r[op]["mean"]) for r in results], unit="ms"))
    return results


# --- Points d'entrée des options 22 à 26 -----------------------------------------------------------------------

def run_profile(console, profile_name):
    """Toutes les mesures d'un profil (options 22 et 23)."""
    console.say(f"\nProfil « {profile_name} » : patientez...")
    out = {"primitives": show_primitives(console, profile_name)}
    show_sizes(console)
    out["sizes"] = size_table()
    out["throughput"] = block_validation_throughput(profile_name)
    show_throughput(console, out["throughput"])
    return out


def run_quick(console):
    return run_profile(console, "rapide")


def run_full(console):
    return run_profile(console, "complet")


def _ask_profile(console):
    return "rapide" if console.ask_int("Profil : 1 = rapide, 2 = complet", 1, 2, default=1) == 1 else "complet"


def run_primitives(console):
    return show_primitives(console, _ask_profile(console))


def run_sizes(console):
    show_sizes(console)


def run_throughput(console):
    name = _ask_profile(console)
    console.say("Patientez...")
    result = block_validation_throughput(name)
    show_environment(console, result["environment"])
    show_throughput(console, result)
    return result
