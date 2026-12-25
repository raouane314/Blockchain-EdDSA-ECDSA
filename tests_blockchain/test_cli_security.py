"""Tests du mode 7 : chaque démonstration est exécutée pour de vrai et ses résultats sont vérifiés."""

import pytest

from blockchain import Wallet
from cli import security_demos as sd
from crypto_layer import ecdsa, eddsa
from crypto_layer import elliptic_curve as ec
from crypto_layer.elliptic_curve import N


def capture():
    lines = []
    return lines, lines.append


# --- Signeurs défectueux : valides, mais dangereux ----------------------------------------------------------------------

def test_flawed_ecdsa_signer_produces_valid_signatures():
    d, q = ecdsa.generate_keypair()
    for k in (1, 2, 12345, N - 1):
        sig = sd.sign_ecdsa_with_nonce(d, b"m", k)
        assert ecdsa.verify(q, b"m", sig)


def test_flawed_eddsa_signer_produces_valid_signatures():
    secret, public = eddsa.generate_keypair()
    sig = sd.sign_eddsa_with_nonce(secret, b"m", 987654321)
    assert eddsa.verify(public, b"m", sig) and len(sig) == 64


def test_blockchain_wallets_never_use_the_flawed_signers():
    """Un portefeuille signe deux messages différents avec deux nonces différents (r différents) : pas de fuite."""
    w = Wallet("ECDSA")
    r_values = {int.from_bytes(bytes.fromhex(w.create_transaction(Wallet("EdDSA").address, 1, n).signature)[:32], "big")
                for n in range(5)}
    assert len(r_values) == 5


# --- 1. Réutilisation du nonce ----------------------------------------------------------------------------------------------

def test_nonce_reuse_recovers_key_and_steals_funds_but_rfc6979_resists():
    lines, out = capture()
    res = sd.demo_nonce_reuse(out)
    assert all(res.values()), res
    text = "\n".join(lines)
    assert "Clé privée retrouvée" in text and "RFC 6979" in text


def test_nonce_reuse_attack_is_real_not_scripted():
    """On refait l'attaque indépendamment : deux signatures au même nonce -> la clé privée exacte est retrouvée."""
    d, q = ecdsa.generate_keypair()
    k = 0xDEADBEEF
    (r, s1), (_, s2) = sd.sign_ecdsa_with_nonce(d, b"un", k), sd.sign_ecdsa_with_nonce(d, b"deux", k)
    e1, e2 = ecdsa.hash_message(b"un"), ecdsa.hash_message(b"deux")
    k_rec = (e1 - e2) * pow(s1 - s2, -1, N) % N
    assert k_rec == k and (s1 * k_rec - e1) * pow(r, -1, N) % N == d


def test_nonce_reuse_attack_fails_with_different_nonces():
    d, q = ecdsa.generate_keypair()
    (r1, s1), (_, s2) = sd.sign_ecdsa_with_nonce(d, b"un", 111), sd.sign_ecdsa_with_nonce(d, b"deux", 222)
    e1, e2 = ecdsa.hash_message(b"un"), ecdsa.hash_message(b"deux")
    k_rec = (e1 - e2) * pow(s1 - s2, -1, N) % N
    assert ecdsa.public_key_from_private((s1 * k_rec - e1) * pow(r1, -1, N) % N) != q


# --- 2. Nonce biaisé ---------------------------------------------------------------------------------------------------------------

def test_biased_nonce_demo_recovers_keys():
    lines, out = capture()
    res = sd.demo_biased_nonce(out, bits=10)                # 1024 valeurs : rapide
    assert res["small_nonce_found"] and res["small_nonce_key_recovered"] and res["related_nonce_key_recovered"]
    assert res["small_nonce_tries"] <= 1 << 10
    assert "NON implémentées" in "\n".join(lines)           # honnêteté : l'attaque par réseaux n'est pas exécutée


def test_find_small_nonce_is_exact_and_bounded():
    for k in (1, 2, 3, 500, 1024):
        r = ec.scalar_mult(k, ec.G)[0] % N
        assert sd._find_small_nonce(r, 10) == (k, k)
    assert sd._find_small_nonce(5, 6)[0] is None             # r qui n'est pas celui d'un petit nonce : introuvable


def test_large_random_nonce_is_not_found_by_the_small_range_search():
    r = ec.scalar_mult(secrets_big(), ec.G)[0] % N
    assert sd._find_small_nonce(r, 8)[0] is None


def secrets_big():
    return N // 3 + 12345


# --- 3. Malléabilité ------------------------------------------------------------------------------------------------------------------

def test_malleability_demo_results():
    lines, out = capture()
    res = sd.demo_malleability(out)
    assert res["both_valid_without_rule"] and res["low_accepted_with_rule"] and res["high_rejected_with_rule"]
    assert res["txid_differs"] and res["original_signature_valid"] and res["variant_valid_without_rule"]
    assert res["variant_signature_valid"] is False and res["chain_rejects_variant"]
    assert "variante refusée par la blockchain" in "\n".join(lines)


# --- 4. Rejeu -----------------------------------------------------------------------------------------------------------------------------

def test_replay_demo_naive_ledger_is_drained_but_chain_resists():
    lines, out = capture()
    res = sd.demo_replay(out)
    for key in ("naive_replayed", "first_accepted", "replay_rejected", "balances_unchanged", "new_txid",
                "consumed_nonce_rejected", "past_nonce_rejected", "future_nonce_rejected", "different_chain_ids",
                "cross_chain_replay_without_chain_id", "chain_id_blocks_cross_chain", "enforcement_rejects_legacy"):
        assert res[key] is True, key
    text = "\n".join(lines)
    assert "REFUSÉE" in text and "chain_id" in text and "inter-chaînes" in text.lower()


# --- 5. EdDSA --------------------------------------------------------------------------------------------------------------------------------

def test_eddsa_nonce_demo_results():
    lines, out = capture()
    res = sd.demo_eddsa_nonce(out, timing_repeat=7)
    for key in ("deterministic", "different_nonce_per_message", "nonce_formula_checked", "flawed_signatures_valid",
                "same_R", "reuse_key_recovered"):
        assert res[key] is True, key
    assert res["timing_ratio"] > 1.15                       # le temps de k.B dépend du poids de Hamming du scalaire
    assert "temps constant" in "\n".join(lines)


# --- Général -----------------------------------------------------------------------------------------------------------------------------

def test_registry_has_five_demos():
    assert len(sd.SECURITY_DEMOS) == 5 and all(callable(f) for _, f in sd.SECURITY_DEMOS)


@pytest.mark.parametrize("name,func", [(n, f) for n, f in sd.SECURITY_DEMOS])
def test_no_demo_prints_a_private_key(name, func, monkeypatch):
    """Les clés (fictives) générées par les démonstrations n'apparaissent jamais dans leur affichage."""
    secrets_seen = []
    real_ecdsa_gen, real_eddsa_gen = ecdsa.generate_private_key, eddsa.generate_secret_key

    def spy_ecdsa():                       # utilisée par ecdsa.generate_keypair ET par les portefeuilles
        d = real_ecdsa_gen()
        secrets_seen.extend([format(d, "064x"), str(d)])
        return d

    def spy_eddsa():
        secret = real_eddsa_gen()
        secrets_seen.append(secret.hex())
        return secret
    monkeypatch.setattr(ecdsa, "generate_private_key", spy_ecdsa)
    monkeypatch.setattr(eddsa, "generate_secret_key", spy_eddsa)
    lines, out = capture()
    kwargs = {"bits": 8} if func is sd.demo_biased_nonce else {}
    func(out, **kwargs)
    text = "\n".join(lines)
    assert secrets_seen and all(secret not in text for secret in secrets_seen)


# --- Structure commune, contre-mesures et secrets ---------------------------------------------------------------------------------

import pytest


@pytest.mark.parametrize("index", range(5))
def test_every_demo_has_the_five_stages_and_never_prints_its_secrets(index):
    lines, out = capture()
    kwargs = {"bits": 8} if index == 1 else ({"timing_repeat": 3} if index == 4 else {})
    res = sd.SECURITY_DEMOS[index][1](out, **kwargs)
    text = "\n".join(lines)
    for stage in ("[1/5] PRINCIPE", "[2/5] SCÉNARIO D'ATTAQUE", "[3/5] RÉSULTAT OBTENU", "[4/5] CONTRE-MESURE",
                  "[5/5] RÉSULTAT APRÈS PROTECTION"):
        assert stage in text, stage
    assert isinstance(res["secrets"], dict)
    for value in res["secrets"].values():
        assert len(value) == 64 and value not in text


def test_countermeasure_results_after_protection():
    _, out = capture()
    r1 = sd.demo_nonce_reuse(out)
    assert r1["rfc6979_attack_fails"] and r1["rfc6979_r_differ"] and r1["rfc6979_signatures_valid"]
    r2 = sd.demo_biased_nonce(out, bits=8)
    assert r2["rfc6979_bruteforce_fails"] and r2["rfc6979_related_fails"] and r2["rfc6979_nonce_large"]
    r3 = sd.demo_malleability(out)
    assert r3["ed25519_strict_rejects_s_plus_l"] and r3["ed25519_original_valid"]


def test_recovered_secrets_are_the_real_ones():
    _, out = capture()
    res = sd.demo_nonce_reuse(out)
    assert res["secrets"]["Démo 1 — clé privée de la victime"] == res["secrets"][
        "Démo 1 — clé privée retrouvée par l'attaquant"]


def test_countermeasure_results_are_really_computed_not_assumed(monkeypatch):
    _, out = capture()
    monkeypatch.setattr(sd.eddsa, "verify", lambda *a, **k: True)           # une vérification qui accepte tout
    assert sd.demo_malleability(out)["ed25519_strict_rejects_s_plus_l"] is False
    monkeypatch.undo()
    monkeypatch.setattr(sd, "refused_on", lambda chain, tx: False)           # une chaîne qui accepte tout
    res = sd.demo_replay(out)
    assert res["chain_id_blocks_cross_chain"] is False and res["enforcement_rejects_legacy"] is False
