"""Tests de la partie E : statistiques, équité des scénarios, protocole, tailles, affichage (aucune valeur inventée)."""

import random

import pytest

from blockchain import Transaction
from cli import performance as perf
from cli.console import Console


def make_console(answers=()):
    lines, queue = [], list(answers)

    def read(prompt=""):
        if not queue:
            raise EOFError
        return queue.pop(0)
    return Console(read, lines.append, read), lines


def test_bar_chart_scales_to_maximum():
    chart = perf.bar_chart([("a", 1.0), ("bb", 4.0), ("c", 0.0)], width=20, unit="ms")
    rows = chart.split("\n")
    assert rows[1].count("#") == 20 and rows[0].count("#") == 5 and rows[2].count("#") == 0
    assert "4.000 ms" in rows[1]
    assert perf.bar_chart([]) == ""


def test_sizes_match_the_formats_actually_used():
    sizes = {algo: (priv, pub, sig) for algo, priv, pub, sig in perf.key_and_signature_sizes()}
    assert sizes["ECDSA"] == (32, 33, 64)
    assert sizes["EdDSA"] == (32, 32, 64)


def test_size_table_labels_every_format():
    rows = perf.size_table()
    formats = " ".join(r[2] for r in rows)
    for label in ("r||s brut", "DER", "point compressé", "graine brute"):
        assert label in formats
    by = {(r[0], r[1], r[2].split(" ")[0]): r[3] for r in rows}
    assert by[("ECDSA", "clé publique", "point")] == 33 and by[("Ed25519", "clé publique", "point")] == 32
    assert by[("ECDSA", "signature", "r||s")] == 64 and by[("Ed25519", "signature", "R||S")] == 64
    der = [r for r in rows if "DER" in r[2]][0][3]
    low, high = (int(x) for x in der.split(" ")[0].split("–"))
    assert 68 <= low <= high <= 72


# --- Statistiques -------------------------------------------------------------------------------------------------------------

def test_describe_statistics_basic_values():
    st = perf.describe_statistics([1.0, 2.0, 3.0, 4.0, 5.0])
    assert st["mean"] == 3.0 and st["median"] == 3.0 and st["min"] == 1.0 and st["max"] == 5.0
    assert st["stdev"] == pytest.approx(1.5811, abs=1e-3) and st["cv"] == pytest.approx(st["stdev"] / 3.0)
    assert st["outliers"] == [] and st["n"] == 5


def test_outliers_are_flagged_but_never_removed():
    data = [10.0, 10.2, 9.9, 10.1, 10.0, 60.0]
    st = perf.describe_statistics(data)
    assert st["outliers"] == [5] and st["n"] == 6 and st["max"] == 60.0
    assert st["mean"] == pytest.approx(sum(data) / 6) and st["median"] < st["mean"]


def test_describe_statistics_edge_cases():
    assert perf.describe_statistics([2.0])["stdev"] == 0.0
    with pytest.raises(ValueError):
        perf.describe_statistics([])


# --- Équité des scénarios -----------------------------------------------------------------------------------------------------------

def test_scenarios_have_identical_structure_and_distribution():
    chains = perf.build_scenarios(8)
    controls = perf.scenario_controls(chains, 8)
    assert controls["ok"]
    sc = controls["scenarios"]
    assert sc["ECDSA seul"]["distribution"] == {"ECDSA": 8, "EdDSA": 0}
    assert sc["EdDSA seul"]["distribution"] == {"ECDSA": 0, "EdDSA": 8}
    assert sc["Mixte ECDSA + EdDSA"]["distribution"] == {"ECDSA": 4, "EdDSA": 4}
    for c in sc.values():
        assert c["n_tx"] == 8 and c["verify_calls"] == 8
    for chain in chains.values():
        block = chain.chain[1]
        assert len({t.amount for t in block.transactions}) == 1 and len({t.recipient for t in block.transactions}) == 1
        assert len({t.sender for t in block.transactions}) == 2
        assert sorted(t.nonce for t in block.transactions) == [0, 0, 1, 1, 2, 2, 3, 3]
        assert chain.is_valid()


def test_controls_detect_an_unfair_scenario():
    chains = perf.build_scenarios(8)
    chains["Mixte ECDSA + EdDSA"] = perf.build_scenario(["ECDSA", "ECDSA"], 8)       # mauvaise répartition
    assert perf.scenario_controls(chains, 8)["ok"] is False


def test_control_restores_verify_signature():
    original = Transaction.verify_signature
    perf.scenario_controls(perf.build_scenarios(4), 4)
    assert Transaction.verify_signature is original


def test_build_scenario_rejects_bad_parameters():
    with pytest.raises(ValueError):
        perf.build_scenario(["ECDSA"], 4)
    with pytest.raises(ValueError):
        perf.build_scenario(["ECDSA", "EdDSA"], 5)


def test_measurement_order_is_randomised_and_covers_every_scenario():
    chains = perf.build_scenarios(4)
    order = []
    original = perf.gc.collect
    seen = []
    perf.gc.collect = lambda *a: seen.append(1) or original()
    try:
        samples = perf.measure_validation(chains, warmup=1, rounds=6, rng=random.Random(1))
    finally:
        perf.gc.collect = original
    assert all(len(v) == 6 and all(x > 0 for x in v) for v in samples.values())
    assert len(seen) == 18
    import gc
    assert gc.isenabled()


def test_gc_state_is_restored_even_when_disabled_before():
    import gc
    gc.disable()
    try:
        perf.measure_validation(perf.build_scenarios(2), warmup=0, rounds=1)
        assert not gc.isenabled()
    finally:
        gc.enable()


# --- Protocole complet ---------------------------------------------------------------------------------------------------------------

@pytest.fixture
def tiny_profile(monkeypatch):
    monkeypatch.setitem(perf.PROFILES, "rapide", {"n_tx": 4, "warmup": 1, "rounds": 4, "repeat_scratch": 2,
                                                  "repeat_reference": 10})


def test_throughput_result_is_computed_from_measurements(tiny_profile):
    res = perf.block_validation_throughput("rapide", random.Random(0))
    assert res["controls"]["ok"] and res["environment"]["n_tx"] == 4 and res["environment"]["profile"] == "rapide"
    for name in perf.SCENARIOS:
        st = res["stats"][name]
        assert st["tx_per_s_mean"] == pytest.approx(4 / (st["mean"] / 1000))
        assert st["tx_per_s_median"] == pytest.approx(4 / (st["median"] / 1000))
        assert len(res["samples"][name]) == 4
    assert res["expected_mixed_median"] == pytest.approx(
        (res["stats"]["ECDSA seul"]["median"] + res["stats"]["EdDSA seul"]["median"]) / 2)


def test_conclusion_names_the_faster_scheme_from_the_measurements():
    """Le sens de la comparaison n'est pas figé : la conclusion automatique suit les médianes mesurées."""
    res = perf.block_validation_throughput("rapide", random.Random(0))
    ecdsa, eddsa = res["stats"]["ECDSA seul"]["median"], res["stats"]["EdDSA seul"]["median"]
    faster = "EdDSA" if eddsa < ecdsa else "ECDSA"
    text = " ".join(perf.conclusions(res))
    assert f"la validation du bloc {faster} seul est environ" in text


def test_environment_info_has_all_fields():
    env = perf.environment_info("complet", perf.PROFILES["complet"])
    for key in ("python", "os", "cryptography", "profile", "rounds", "n_tx", "date", "repeat_scratch"):
        assert env[key] not in (None, "")
    assert env["n_tx"] == 20 and env["repeat_reference"] == 1000


def test_profiles_are_well_formed():
    assert set(perf.PROFILES) == {"rapide", "complet"}
    fast, full = perf.PROFILES["rapide"], perf.PROFILES["complet"]
    for key in fast:
        assert fast[key] <= full[key]
    assert full["n_tx"] % 2 == 0 and fast["n_tx"] % 2 == 0


def test_conclusions_are_cautious_and_depend_on_measures():
    base = {"controls": {"ok": True}, "notes": [],
            "stats": {"ECDSA seul": {"median": 200.0}, "EdDSA seul": {"median": 40.0}}}
    text = " ".join(perf.conclusions(base))
    assert "EdDSA seul est environ 5.0 fois plus rapide" in text and "supériorité universelle" in text
    swapped = {"controls": {"ok": True}, "notes": [],
               "stats": {"ECDSA seul": {"median": 40.0}, "EdDSA seul": {"median": 200.0}}}
    assert "ECDSA seul est environ 5.0 fois plus rapide" in " ".join(perf.conclusions(swapped))
    unfair = dict(base, controls={"ok": False})
    assert "aucune conclusion" in " ".join(perf.conclusions(unfair))
    incoherent = dict(base, notes=["Incohérence : ..."])
    assert "aucune conclusion" in " ".join(perf.conclusions(incoherent))


def test_incoherent_measurements_produce_a_warning(monkeypatch, tiny_profile):
    def fake(chains, warmup, rounds, rng=None):
        return {"ECDSA seul": [100.0] * rounds, "EdDSA seul": [20.0] * rounds, "Mixte ECDSA + EdDSA": [5.0] * rounds}
    monkeypatch.setattr(perf, "measure_validation", fake)
    res = perf.block_validation_throughput("rapide")
    assert any("Incohérence" in n for n in res["notes"])
    assert res["mixed_deviation"] > perf.COHERENCE_TOLERANCE


def test_unstable_measurements_are_reported_without_removal(monkeypatch, tiny_profile):
    def fake(chains, warmup, rounds, rng=None):
        return {"ECDSA seul": [100.0, 400.0, 110.0, 90.0], "EdDSA seul": [20.0] * 4,
                "Mixte ECDSA + EdDSA": [60.0] * 4}
    monkeypatch.setattr(perf, "measure_validation", fake)
    res = perf.block_validation_throughput("rapide")
    assert any("instable" in n for n in res["notes"]) and len(res["samples"]["ECDSA seul"]) == 4


def test_throughput_display_contains_method_controls_and_conclusions(tiny_profile):
    console, lines = make_console()
    res = perf.block_validation_throughput("rapide", random.Random(0))
    perf.show_throughput(console, res)
    text = "\n".join(lines)
    for expected in ["validate_chain", "Exclus : génération de clés", "Contrôles d'équité", "Appels verify", "Médiane ms",
                     "Temps individuels", "tx/s", "Conclusions automatiques", "Ordre des scénarios"]:
        assert expected in text


def test_run_profile_prints_all_sections_and_returns_data(tiny_profile):
    console, lines = make_console()
    res = perf.run_profile(console, "rapide")
    text = "\n".join(lines)
    for expected in ["Environnement de mesure", "KeyGen (ms)", "Signature (ms)", "Vérif. (ms)", "Rapports",
                     "Graphique : Signature", "Tailles des clés", "Débit de validation d'un bloc de 4 transactions",
                     "répétitions diffère"]:
        assert expected in text
    assert len(res["primitives"]) == 4 and res["throughput"]["controls"]["ok"] and res["sizes"]
    by = {(r["family"], r["kind"]): r for r in res["primitives"]}
    assert by[("ECDSA", "scratch")]["sign"]["mean"] > by[("ECDSA", "reference")]["sign"]["mean"]


def test_option_entry_points(tiny_profile):
    console, lines = make_console(["1"])
    perf.run_sizes(console)
    assert "Tailles des clés" in "\n".join(lines)
    console, lines = make_console(["1"])
    perf.run_throughput(console)
    assert "Débit de validation" in "\n".join(lines)
    console, lines = make_console(["1"])
    perf.run_primitives(console)
    assert "Primitives (ms)" in "\n".join(lines)


def test_scenario_order_is_shuffled_every_round():
    calls = []

    class Recorder(random.Random):
        def shuffle(self, x):
            calls.append(list(x))
            super().shuffle(x)
    perf.measure_validation(perf.build_scenarios(2), warmup=0, rounds=5, rng=Recorder(3))
    assert len(calls) == 5 and all(sorted(c) == sorted(perf.SCENARIOS) for c in calls)
