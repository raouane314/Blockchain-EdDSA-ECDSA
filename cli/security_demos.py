"""
Mode 7 : démonstrations de sécurité (préparation de la partie D).

Chaque démonstration est RÉELLEMENT exécutée sur des clés et transactions fictives, créées pour
l'occasion dans une blockchain isolée : aucune clé de la session de l'utilisateur n'est utilisée. Les clés
privées (même fictives) ne sont jamais affichées : on prouve la réussite d'une attaque en comparant la clé
PUBLIQUE ou l'adresse dérivée de la clé retrouvée avec celle de la victime.

Les attaques n'ont de sens que contre des signatures FAIBLES. Pour les produire, ce module contient deux
signeurs volontairement défectueux (``sign_ecdsa_with_nonce`` et ``sign_eddsa_with_nonce``) : ils servent
uniquement ici et ne sont utilisés nulle part dans la blockchain, qui signe toujours avec ``crypto_layer``.
Les signatures qu'ils produisent sont vérifiées par les fonctions ``verify`` de ``crypto_layer`` : elles sont
bien valides, c'est précisément le danger.

Chaque fonction ``demo_*`` retourne un dictionnaire de résultats (booléens et mesures) utilisé par les tests.
"""

import hashlib
import secrets
import statistics
import time

from blockchain import Blockchain, InvalidTransactionError, Transaction, Wallet
from crypto_layer import ecdsa, eddsa
from crypto_layer import elliptic_curve as ec
from crypto_layer.modular_arithmetic import mod_inv

N = ec.N
SMALL_NONCE_BITS = 16          # nonce « prévisible » : choisi dans [1, 2^16]


# --- Signeurs volontairement défectueux (usage pédagogique uniquement) ----------------------------------------------

def sign_ecdsa_with_nonce(d, message, k):
    """ECDSA avec un nonce k IMPOSÉ par l'appelant (sans low-S). Défectueux si k est répété, petit ou prévisible."""
    e = ecdsa.hash_message(message)
    r = ec.scalar_mult(k, ec.G)[0] % N
    s = (mod_inv(k, N) * (e + r * d)) % N
    return r, s


def sign_eddsa_with_nonce(secret, message, r):
    """Ed25519 avec un scalaire de nonce r IMPOSÉ par l'appelant (au lieu de SHA-512(préfixe ‖ message))."""
    a, _ = eddsa.expand_secret(secret)
    public = eddsa.public_key_from_secret(secret)
    big_r = eddsa.point_compress(eddsa.scalar_mult(r, eddsa.B))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % eddsa.L
    s = (r + k * a) % eddsa.L
    return big_r + s.to_bytes(32, "little")


def _head(out, text):
    out("\n" + "-" * 70 + f"\n {text}\n" + "-" * 70)


def _stage(out, number, text):
    """Étapes communes des démonstrations : 1 Principe, 2 Scénario d'attaque, 3 Résultat obtenu, 4 Contre-mesure,
    5 Résultat après protection."""
    names = {1: "PRINCIPE", 2: "SCÉNARIO D'ATTAQUE", 3: "RÉSULTAT OBTENU", 4: "CONTRE-MESURE",
             5: "RÉSULTAT APRÈS PROTECTION"}
    out(f"\n[{number}/5] {names[number]}")
    for line in text.split("\n"):
        out("   " + line)


def _random_nonce():
    return secrets.randbelow(N - 1) + 1


# --- 1. Réutilisation du nonce en ECDSA -----------------------------------------------------------------------------------

def demo_nonce_reuse(out=print):
    """Deux signatures ECDSA avec le MÊME nonce k révèlent la clé privée, puis les fonds de la victime."""
    _head(out, "1. Réutilisation du nonce en ECDSA")
    _stage(out, 1, "s = k^-1 (e + r.d). Si k est identique pour deux messages, r est identique et\n"
                   "s1 - s2 = k^-1 (e1 - e2)  =>  k = (e1 - e2)/(s1 - s2)  puis  d = (s1.k - e1)/r.")
    d, q = ecdsa.generate_keypair()
    m1, m2 = b"Virement de 10 vers Bob", b"Virement de 99 vers Mallory"
    k = _random_nonce()
    sig1, sig2 = sign_ecdsa_with_nonce(d, m1, k), sign_ecdsa_with_nonce(d, m2, k)
    res = {"signatures_valid": ecdsa.verify(q, m1, sig1) and ecdsa.verify(q, m2, sig2),
           "same_r": sig1[0] == sig2[0]}
    _stage(out, 2, "Un signeur défectueux (nonce imposé, ici répété) signe deux messages avec la clé de la victime ;\n"
                   "l'attaquant observe les deux signatures publiques (et connaît les messages).")
    e1, e2 = ecdsa.hash_message(m1), ecdsa.hash_message(m2)
    (r1, s1), (_, s2) = sig1, sig2
    k_rec = ((e1 - e2) * mod_inv((s1 - s2) % N, N)) % N
    d_rec = ((s1 * k_rec - e1) * mod_inv(r1, N)) % N
    res["nonce_recovered"] = k_rec == k
    res["key_recovered"] = ecdsa.public_key_from_private(d_rec) == q
    victim, attacker, mallory = Wallet("ECDSA", d), Wallet("ECDSA", d_rec), Wallet("EdDSA")
    chain = Blockchain({victim.address: 100}, difficulty=1)
    chain.add_transaction(attacker.create_transaction(mallory.address, 100, 0))
    chain.mine_pending_transactions()
    res["same_address"] = attacker.address == victim.address
    res["funds_stolen"] = chain.get_balance(mallory.address) == 100 and chain.get_balance(victim.address) == 0
    _stage(out, 3, f"Les deux signatures sont valides : {res['signatures_valid']} ; r1 == r2 : {res['same_r']}\n"
                   f"Nonce retrouvé : {res['nonce_recovered']}\n"
                   f"Clé privée retrouvée (sa clé publique égale celle de la victime) : {res['key_recovered']}\n"
                   f"Chaîne de test : Mallory reçoit {chain.get_balance(mallory.address)}, victime : "
                   f"{chain.get_balance(victim.address)} (chaîne valide : {chain.is_valid()})\n"
                   "(La clé retrouvée n'est pas affichée ; consultation : menu Paramètres, « Afficher temporairement les clés privées ».)")
    _stage(out, 4, "Nonce déterministe RFC 6979 : k = HMAC-DRBG(clé privée, hash du message), c'est le signeur de crypto_layer.")
    s_safe1, s_safe2 = ecdsa.sign(d, m1), ecdsa.sign(d, m2)
    e1, e2 = ecdsa.hash_message(m1), ecdsa.hash_message(m2)
    k_wrong = ((e1 - e2) * mod_inv((s_safe1[1] - s_safe2[1]) % N, N)) % N
    wrong = ((s_safe1[1] * k_wrong - e1) * mod_inv(s_safe1[0], N)) % N
    res["rfc6979_r_differ"] = s_safe1[0] != s_safe2[0]
    res["rfc6979_attack_fails"] = ecdsa.public_key_from_private(wrong) != q
    res["rfc6979_signatures_valid"] = ecdsa.verify(q, m1, s_safe1) and ecdsa.verify(q, m2, s_safe2)
    res["rfc6979_deterministic"] = ecdsa.sign(d, m1) == s_safe1
    _stage(out, 5, f"Signatures RFC 6979 valides : {res['rfc6979_signatures_valid']} ; r1 != r2 : {res['rfc6979_r_differ']} ; "
                   f"déterministe : {res['rfc6979_deterministic']}\n"
                   f"La même formule d'attaque échoue : {res['rfc6979_attack_fails']}")
    res["secrets"] = {"Démo 1 — clé privée de la victime": format(d, "064x"),
                      "Démo 1 — clé privée retrouvée par l'attaquant": format(d_rec, "064x"),
                      "Démo 1 — nonce réutilisé k": format(k, "064x")}
    return res


# --- 2. Nonce biaisé / prévisible -------------------------------------------------------------------------------------------

def _find_small_nonce(r, bits):
    """Cherche k dans [1, 2^bits] tel que (k.G).x mod n = r ; additions successives P <- P + G."""
    point = ec.G
    for k in range(1, (1 << bits) + 1):
        if point[0] % N == r:
            return k, k
        point = ec.point_add(point, ec.G)
    return None, 1 << bits


def demo_biased_nonce(out=print, bits=SMALL_NONCE_BITS):
    """Nonce de faible entropie (petit) ou liés entre eux (k2 = k1 + 1) : la clé privée est retrouvée."""
    _head(out, "2. Nonce biaisé ou prévisible en ECDSA")
    _stage(out, 1, "La sécurité d'ECDSA repose sur un nonce k secret et uniforme sur [1, n-1]. Un nonce de faible entropie\n"
                   "ou lié à un autre nonce rend l'équation s = k^-1 (e + r.d) résoluble en d.")
    d, q = ecdsa.generate_keypair()
    res = {}
    _stage(out, 2, f"(a) k choisi dans [1, 2^{bits}] ({1 << bits} valeurs) : recherche exhaustive à partir d'UNE signature.\n"
                   "(b) Nonces liés k2 = k1 + 1 (compteur, générateur prévisible) : deux signatures suffisent.\n"
                   "(c) Biais partiel (quelques bits connus) : attaques par réseaux euclidiens, NON implémentées ici.")
    m = b"Message signe avec un nonce trop petit"
    k = secrets.randbelow(1 << bits) + 1
    r, s = sign_ecdsa_with_nonce(d, m, k)
    t0 = time.perf_counter()
    k_found, tries = _find_small_nonce(r, bits)
    elapsed = time.perf_counter() - t0
    e = ecdsa.hash_message(m)
    d_rec = ((s * k_found - e) * mod_inv(r, N)) % N if k_found else None
    res["small_nonce_found"] = k_found == k
    res["small_nonce_key_recovered"] = d_rec is not None and ecdsa.public_key_from_private(d_rec) == q
    res["small_nonce_tries"] = tries
    k1 = _random_nonce() % (N - 2) + 1
    m1, m2 = b"Premier message", b"Deuxieme message"
    (r1, s1), (r2, s2) = sign_ecdsa_with_nonce(d, m1, k1), sign_ecdsa_with_nonce(d, m2, k1 + 1)
    e1, e2 = ecdsa.hash_message(m1), ecdsa.hash_message(m2)
    inv_s1 = mod_inv(s1, N)
    num = (e2 - s2 - s2 * e1 * inv_s1) % N
    den = (s2 * r1 * inv_s1 - r2) % N
    d_rec2 = (num * mod_inv(den, N)) % N
    res["related_nonce_key_recovered"] = ecdsa.public_key_from_private(d_rec2) == q
    _stage(out, 3, f"(a) Nonce retrouvé après {tries} essais en {elapsed:.2f} s -> clé retrouvée : "
                   f"{res['small_nonce_key_recovered']} (avec 256 bits uniformes : environ 2^255 essais).\n"
                   f"(b) Clé retrouvée avec deux signatures : {res['related_nonce_key_recovered']}\n"
                   "(c) Non démontré : les attaques sur biais partiel ne sont pas implémentées dans ce projet.")
    _stage(out, 4, "Nonce déterministe RFC 6979 (ECDSA) : k dépend de la clé privée et du message, jamais d'un compteur ni\n"
                   "d'un petit intervalle ; il est imprévisible sans la clé.")
    s_safe = ecdsa.sign(d, m)
    r_safe, s_safe_v = s_safe
    k_safe = ecdsa.rfc6979_nonce(d, m)
    res["rfc6979_nonce_large"] = k_safe.bit_length() > bits + 100
    # Recherche exhaustive sur le même intervalle réduit : ne doit rien trouver
    found_safe, _ = _find_small_nonce(r_safe, bits)
    res["rfc6979_bruteforce_fails"] = found_safe is None
    sig_a, sig_b = ecdsa.sign(d, m1), ecdsa.sign(d, m2)
    ea, eb = ecdsa.hash_message(m1), ecdsa.hash_message(m2)
    inv_a = mod_inv(sig_a[1], N)
    den2 = (sig_b[1] * sig_a[0] * inv_a - sig_b[0]) % N
    wrong = ((eb - sig_b[1] - sig_b[1] * ea * inv_a) * mod_inv(den2, N)) % N if den2 else 0
    res["rfc6979_related_fails"] = wrong == 0 or ecdsa.public_key_from_private(wrong) != q
    _stage(out, 5, f"Nonce RFC 6979 de taille complète ({k_safe.bit_length()} bits) : {res['rfc6979_nonce_large']}\n"
                   f"La recherche exhaustive sur [1, 2^{bits}] ne trouve rien : {res['rfc6979_bruteforce_fails']}\n"
                   f"La formule des nonces liés échoue : {res['rfc6979_related_fails']}")
    res["secrets"] = {"Démo 2 — clé privée de la victime": format(d, "064x"),
                      "Démo 2 — nonce faible k": format(k, "064x")}
    return res


# --- 3. Malléabilité et Low-S ----------------------------------------------------------------------------------------------------

def demo_malleability(out=print):
    """(r, s) et (r, n - s) sont deux signatures valides du même message : la règle low-S en refuse une."""
    _head(out, "3. Malléabilité de signature ECDSA et contre-mesure Low-S")
    _stage(out, 1, "Si (r, s) est valide, (r, n - s) l'est aussi : un tiers peut changer la signature SANS la clé privée.\n"
                   "Le TX_ID couvre la signature : la variante produit donc un autre TX_ID pour la même opération.")
    d, q = ecdsa.generate_keypair()
    m = b"Message quelconque"
    r, s = ecdsa.sign(d, m)
    low, high = (r, s), (r, N - s)
    res = {"low_is_low": s <= N // 2,
           "both_valid_without_rule": ecdsa.verify(q, m, low) and ecdsa.verify(q, m, high),
           "high_rejected_with_rule": not ecdsa.verify(q, m, high, require_low_s=True),
           "low_accepted_with_rule": ecdsa.verify(q, m, low, require_low_s=True)}
    alice, bob = Wallet("ECDSA"), Wallet("EdDSA")
    chain = Blockchain({alice.address: 100}, difficulty=1)
    tx = alice.create_transaction(bob.address, 10, 0)
    r_tx, s_tx = ecdsa.signature_from_bytes(bytes.fromhex(tx.signature))
    variant = Transaction(tx.sender, tx.recipient, tx.amount, tx.nonce, tx.timestamp, tx.signature_type,
                          ecdsa.signature_to_bytes((r_tx, N - s_tx)).hex())
    res["txid_differs"] = variant.tx_id != tx.tx_id
    res["original_signature_valid"] = tx.verify_signature()
    res["variant_signature_valid"] = variant.verify_signature()
    res["variant_valid_without_rule"] = ecdsa.verify(ecdsa.public_key_from_bytes(bytes.fromhex(tx.sender)),
                                                     tx.signing_payload(), (r_tx, N - s_tx))
    _stage(out, 2, "L'attaquant intercepte une transaction signée et diffuse la variante (r, n - s) avant elle.")
    _stage(out, 3, f"Sans règle low-S : (r, s) valide et (r, n-s) valide : {res['both_valid_without_rule']}\n"
                   f"TX_ID original {tx.tx_id[:16]}…  variante {variant.tx_id[:16]}…  différents : {res['txid_differs']}\n"
                   f"Variante valide mathématiquement : {res['variant_valid_without_rule']}")
    _stage(out, 4, "Règle low-S : seules les signatures avec s <= n/2 sont acceptées (une seule forme canonique par signature).")
    try:
        chain.add_transaction(variant)
        res["chain_rejects_variant"] = False
        msg = "variante acceptée (anormal)"
    except InvalidTransactionError as exc:
        res["chain_rejects_variant"] = True
        msg = f"variante refusée par la blockchain : {exc}"
    chain.add_transaction(tx)
    # Ed25519 : variante S + L
    secret, public = eddsa.generate_keypair()
    me = b"Message Ed25519"
    sig = eddsa.sign(secret, me)
    big_s = int.from_bytes(sig[32:], "little")
    variant_ed = sig[:32] + (big_s + eddsa.L).to_bytes(32, "little")
    res["ed25519_strict_rejects_s_plus_l"] = not eddsa.verify(public, me, variant_ed, strict=True)
    res["ed25519_original_valid"] = eddsa.verify(public, me, sig)
    _stage(out, 5, f"Blockchain : {msg}\n"
                   f"Avec low-S : (r, s) accepté : {res['low_accepted_with_rule']} ; (r, n-s) refusé : {res['high_rejected_with_rule']}\n"
                   f"Transaction d'origine acceptée dans la mempool.\n"
                   f"Ed25519 : la variante (R, S + L) est refusée par la vérification stricte (S < L) : "
                   f"{res['ed25519_strict_rejects_s_plus_l']}.\n"
                   "Attention : c'est une règle de forme canonique de S, différente de Low-S (qui élimine l'ambiguïté\n"
                   "s / n-s propre à ECDSA) ; les deux règles ne sont pas strictement équivalentes.")
    res["secrets"] = {}
    return res


# --- 4. Rejeu de transaction ----------------------------------------------------------------------------------------------------

def demo_replay(out=print):
    """Sans nonce de compte, une transaction valide peut être rejouée ; la blockchain l'empêche."""
    _head(out, "4. Attaque par rejeu de transaction")
    _stage(out, 1, "Une transaction signée reste valide indéfiniment : si rien ne la rend « consommée », n'importe qui peut\n"
                   "la renvoyer. Défenses : nonce de compte, TX_ID mémorisé, identifiant de chaîne (chain_id) signé.")
    alice, bob = Wallet("ECDSA"), Wallet("EdDSA")
    tx = alice.create_transaction(bob.address, 40, 0)
    res = {}
    ledger = {alice.address: 100, bob.address: 0}
    _stage(out, 2, "(a) Registre NAÏF (signature + solde vérifiés, ni nonce ni TX_ID mémorisé).\n"
                   "(b) Rejeu dans la même chaîne : même transaction, puis nouveau TX_ID avec un nonce déjà consommé,\n"
                   "    puis nonces incorrects (passé, futur).\n"
                   "(c) Rejeu INTER-CHAÎNES : deux chaînes avec les mêmes comptes mais des Genesis différents.")
    for attempt in (1, 2):
        if tx.verify_signature() and ledger[alice.address] >= tx.amount:
            ledger[alice.address] -= tx.amount
            ledger[bob.address] += tx.amount
    res["naive_replayed"] = ledger[bob.address] == 80
    lines = [f"(a) Registre naïf : Bob a reçu {ledger[bob.address]} alors qu'Alice n'a signé qu'un paiement de 40 : "
             f"rejeu réussi = {res['naive_replayed']}"]

    chain = Blockchain({alice.address: 100}, difficulty=1)
    chain.add_transaction(tx)
    chain.mine_pending_transactions()
    res["first_accepted"] = chain.get_balance(bob.address) == 40
    try:
        chain.add_transaction(tx)
        res["replay_rejected"] = False
    except InvalidTransactionError as exc:
        res["replay_rejected"] = True
        lines.append(f"(b) Même transaction rejouée : REFUSÉE ({exc})")
    res["balances_unchanged"] = (chain.get_balance(alice.address), chain.get_balance(bob.address)) == (60, 40)
    # nouveau TX_ID (autre timestamp) mais nonce déjà consommé
    again = alice.create_transaction(bob.address, 40, 0, timestamp=tx.timestamp + 1)
    res["new_txid"] = again.tx_id != tx.tx_id

    def refused(t):
        try:
            chain.add_transaction(t)
            return False
        except InvalidTransactionError:
            return True
    res["consumed_nonce_rejected"] = refused(again)
    res["past_nonce_rejected"] = refused(alice.create_transaction(bob.address, 1, 0, timestamp=tx.timestamp + 2))
    res["future_nonce_rejected"] = refused(alice.create_transaction(bob.address, 1, 5))
    lines.append(f"    Nouveau TX_ID ({res['new_txid']}) mais nonce 0 déjà consommé : refusée = {res['consumed_nonce_rejected']} ; "
                 f"nonce passé refusé = {res['past_nonce_rejected']} ; nonce futur (5 au lieu de 1) refusé = "
                 f"{res['future_nonce_rejected']}")
    lines.append(f"    Soldes inchangés : Alice {chain.get_balance(alice.address)}, Bob {chain.get_balance(bob.address)}")

    # (c) inter-chaînes
    t0 = 1_700_000_000
    chain_a = Blockchain({alice.address: 100}, difficulty=1, genesis_timestamp=t0)
    chain_b = Blockchain({alice.address: 100}, difficulty=1, genesis_timestamp=t0 + 1)
    legacy = alice.create_transaction(bob.address, 30, 0)                  # sans chain_id
    accepted_a = not refused_on(chain_a, legacy)
    accepted_b = not refused_on(chain_b, legacy)
    res["different_chain_ids"] = chain_a.chain_id != chain_b.chain_id
    res["cross_chain_replay_without_chain_id"] = accepted_a and accepted_b
    signed_a = alice.create_transaction(bob.address, 30, 0, chain_id=chain_a.chain_id)
    chain_a2 = Blockchain({alice.address: 100}, difficulty=1, genesis_timestamp=t0)
    chain_a2.add_transaction(signed_a)
    res["chain_id_blocks_cross_chain"] = refused_on(chain_b, signed_a)
    strict = Blockchain({alice.address: 100}, difficulty=1, genesis_timestamp=t0, enforce_chain_id=True)
    res["enforcement_rejects_legacy"] = refused_on(strict, legacy)
    lines.append(f"(c) Deux chaînes, mêmes comptes, chain_id différents : {res['different_chain_ids']}.\n"
                 f"    Transaction SANS chain_id acceptée par les deux chaînes : {res['cross_chain_replay_without_chain_id']}.")
    _stage(out, 3, "\n".join(lines))
    _stage(out, 4, "chain_id (= hash du Genesis) inclus dans le message signé ; chaîne avec enforce_chain_id=True qui\n"
                   "exige ce champ. Le nonce de compte et le TX_ID restent les protections dans une même chaîne.")
    _stage(out, 5, f"Transaction signée pour la chaîne A refusée par la chaîne B : {res['chain_id_blocks_cross_chain']}\n"
                   f"Chaîne avec enforce_chain_id : transaction sans chain_id refusée : {res['enforcement_rejects_legacy']}\n"
                   f"Chaîne valide : {chain.is_valid()}")
    res["secrets"] = {}
    return res


def refused_on(chain, tx):
    """True si la chaîne refuse la transaction."""
    try:
        chain.add_transaction(tx)
        return False
    except InvalidTransactionError:
        return True


# --- 5. Sécurité du nonce en EdDSA ------------------------------------------------------------------------------------------------

def _timing(func, repeat):
    samples = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        func()
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def demo_eddsa_nonce(out=print, timing_repeat=15):
    """Nonce déterministe d'Ed25519, danger d'un nonce réutilisé, et limites face aux canaux auxiliaires."""
    _head(out, "5. Sécurité du nonce dans EdDSA (Ed25519)")
    _stage(out, 1, "Ed25519 dérive le nonce r = SHA-512(préfixe secret ‖ message) mod L : aucun tirage aléatoire à la\n"
                   "signature. Mais si un signeur réutilise r avec deux messages, le secret fuit (S1 - S2 = (k1 - k2).a).")
    secret, public = eddsa.generate_keypair()
    m1, m2 = b"Message A", b"Message B"
    res = {}
    sig_a1, sig_a2, sig_b = eddsa.sign(secret, m1), eddsa.sign(secret, m1), eddsa.sign(secret, m2)
    res["deterministic"] = sig_a1 == sig_a2
    res["different_nonce_per_message"] = sig_a1[:32] != sig_b[:32]
    _, prefix = eddsa.expand_secret(secret)
    r = int.from_bytes(hashlib.sha512(prefix + m1).digest(), "little") % eddsa.L
    res["nonce_formula_checked"] = eddsa.point_compress(eddsa.scalar_mult(r, eddsa.B)) == sig_a1[:32]
    _stage(out, 2, "Un signeur DÉFECTUEUX impose le même nonce r aux messages A et B ; l'attaquant lit les deux signatures.")
    r_fixed = secrets.randbelow(eddsa.L - 1) + 1
    s1, s2 = sign_eddsa_with_nonce(secret, m1, r_fixed), sign_eddsa_with_nonce(secret, m2, r_fixed)
    res["flawed_signatures_valid"] = eddsa.verify(public, m1, s1) and eddsa.verify(public, m2, s2)
    res["same_R"] = s1[:32] == s2[:32]
    k1 = int.from_bytes(hashlib.sha512(s1[:32] + public + m1).digest(), "little") % eddsa.L
    k2 = int.from_bytes(hashlib.sha512(s2[:32] + public + m2).digest(), "little") % eddsa.L
    big_s1, big_s2 = int.from_bytes(s1[32:], "little"), int.from_bytes(s2[32:], "little")
    a_rec = ((big_s1 - big_s2) * pow(k1 - k2, -1, eddsa.L)) % eddsa.L
    res["reuse_key_recovered"] = eddsa.point_compress(eddsa.scalar_mult(a_rec, eddsa.B)) == public
    _stage(out, 3, f"Signatures défectueuses valides : {res['flawed_signatures_valid']} ; même R : {res['same_R']}\n"
                   f"Scalaire secret retrouvé (a.B = clé publique) : {res['reuse_key_recovered']}\n"
                   "(Le scalaire retrouvé n'est pas affiché ; consultation : menu Paramètres, « Afficher temporairement les clés privées ».)")
    _stage(out, 4, "Nonce déterministe de la norme RFC 8032 : le même message donne toujours la même signature, et des\n"
                   "messages différents donnent des nonces différents, sans dépendre d'un générateur aléatoire.")
    _stage(out, 5, f"Même message signé deux fois -> signatures identiques : {res['deterministic']}\n"
                   f"Messages différents -> R différents : {res['different_nonce_per_message']}\n"
                   f"Nonce recalculé SHA-512(préfixe ‖ message) mod L : R = r.B égal au R de la signature : "
                   f"{res['nonce_formula_checked']}")
    out("\n   Limites (canaux auxiliaires) : le nonce déterministe protège contre un mauvais aléa, PAS contre les\n"
        "   attaques par temps, consommation ou injection de fautes.")
    low, high = 1 << 251, (1 << 252) - 1
    t_low = _timing(lambda: eddsa.scalar_mult(low, eddsa.B), timing_repeat)
    t_high = _timing(lambda: eddsa.scalar_mult(high, eddsa.B), timing_repeat)
    res["timing_ratio"] = t_high / t_low
    out(f"   Mesure INDICATIVE sur notre implémentation Python (scalaire de poids de Hamming 1 : {t_low * 1000:.2f} ms ; "
        f"poids 252 : {t_high * 1000:.2f} ms ; rapport x{res['timing_ratio']:.2f}, médiane de {timing_repeat} mesures).\n"
        "   Elle montre que notre code n'est pas à temps constant ; elle ne prouve PAS qu'une attaque pratique par\n"
        "   canal temporel soit réalisable (bruit, réseau, interpréteur). Les bibliothèques de production visent le temps constant.")
    res["secrets"] = {"Démo 5 — graine Ed25519 de la victime": secret.hex(),
                      "Démo 5 — scalaire secret retrouvé a": format(a_rec, "064x"),
                      "Démo 5 — nonce réutilisé r": format(r_fixed, "064x")}
    return res


SECURITY_DEMOS = [
    ("Réutilisation du nonce en ECDSA", demo_nonce_reuse),
    ("Biais du nonce en ECDSA", demo_biased_nonce),
    ("Malléabilité de signature et contre-mesure Low-S", demo_malleability),
    ("Attaque par rejeu de transaction", demo_replay),
    ("Sécurité du nonce dans EdDSA", demo_eddsa_nonce),
]
