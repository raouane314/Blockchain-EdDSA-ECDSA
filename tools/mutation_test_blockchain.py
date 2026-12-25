"""
Test de mutation de la PARTIE C (blockchain) ET de son interface interactive (cli/) : injecte UN bug à la fois
dans une copie du projet (contrôle de nonce, de solde, de signature, de PoW, d'atomicité, validation des saisies,
import de clés, démonstrations... supprimé ou faussé), puis lance les tests concernés. Mutant « tué » = au moins un test échoue. Survivant = mutant équivalent
ou test manquant. Le projet d'origine n'est jamais modifié.

Mutant 33 (revalidation sans copie d'état) : ÉQUIVALENT, apply_transaction ne modifie l'état qu'en cas de succès.

Usage :  python tools/mutation_test_blockchain.py [nb_processus]
         MUT=1,5 python tools/mutation_test_blockchain.py     (seulement certains mutants)
"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = "blockchain.py"
M = [
 (B, "    if tx.nonce < expected:\n", "    if False:\n", "Nonce déjà consommé non refusé (rejeu)"),
 (B, "    if tx.nonce > expected:\n", "    if False:\n", "Trou de nonce accepté"),
 (B, "    if tx.amount > balance:\n", "    if False:\n", "Solde insuffisant non refusé"),
 (B, "    if tx_id in state.tx_ids:\n", "    if False:\n", "Doublon de transaction non refusé"),
 (B, "    if not tx.verify_signature():", "    if False:", "Signature non vérifiée"),
 (B, "    state.balances[sender] = balance - tx.amount\n", "    pass\n", "Débit de l'expéditeur oublié"),
 (B, "    state.nonces[sender] = expected + 1\n", "    state.nonces[sender] = expected\n", "Nonce de compte non incrémenté"),
 (B, "        if block.index != previous.index + 1:", "        if False:", "Index non vérifié"),
 (B, "        if block.previous_hash != previous.hash:", "        if False:", "previous_hash non vérifié"),
 (B, "        block.check_hash()                                                              # 3\n", "", "Hash du bloc non recalculé"),
 (B, "        block.check_proof_of_work()                                                     # 4\n", "", "PoW non vérifiée"),
 (B, "        if block.difficulty != self.difficulty:", "        if False:", "Difficulté de la chaîne non imposée"),
 (B, "        block.check_merkle_root()                                                       # 5\n", "", "Racine de Merkle non vérifiée"),
 (B, "        if block.allocations:\n", "        if False:\n", "Allocations acceptées hors Genesis"),
 (B, "        if block.timestamp < previous.timestamp:", "        if False:", "Horodatage décroissant accepté"),
 (B, "        if len(block.transactions) > self.max_transactions_per_block:", "        if False:", "Taille maximale de bloc ignorée"),
 (B, "        new_state = state.copy()\n        for position", "        new_state = state\n        for position", "Atomicité perdue (état modifié en place)"),
 (B, "        if genesis.hash != trusted_hash:", "        if False:", "Genesis de confiance non comparé"),
 (B, "                and state.tx_ids == self._state.tx_ids)", "                and True)", "is_valid ignore le cache des tx_ids"),
 (B, "        return (state.balances == self._state.balances and state.nonces == self._state.nonces", "        return (True and state.nonces == self._state.nonces", "is_valid ignore le cache des soldes"),
 ("signatures.py", "require_low_s=True", "require_low_s=False", "ECDSA : low-S non exigé (malléabilité)"),
 ("signatures.py", "strict=True", "strict=False", "EdDSA : vérification non stricte"),
 ("merkle_tree.py", 'LEAF_PREFIX = b"\\x00"', 'LEAF_PREFIX = b""', "Merkle : préfixe de feuille supprimé"),
 ("merkle_tree.py", 'NODE_PREFIX = b"\\x01"', 'NODE_PREFIX = b""', "Merkle : préfixe de nœud supprimé"),
 ("merkle_tree.py", "padded = level + [level[-1]] if len(level) % 2 == 1 else level", "padded = level + [level[0]] if len(level) % 2 == 1 else level", "Merkle : duplication du mauvais nœud"),
 ("proof_of_work.py", 'hash_hex.startswith("0" * difficulty)', 'hash_hex.startswith("0" * (difficulty - 1))', "PoW : un zéro de moins suffit"),
 ("transaction.py", "return DOMAIN_TX_SIGN + canonical_json(self._signed_fields())", "return DOMAIN_TX_SIGN + canonical_json({k: v for k, v in self._signed_fields().items() if k != 'signature_type'})", "signature_type hors du message signé"),
 ("transaction.py", "return DOMAIN_TX_SIGN + canonical_json(self._signed_fields())", "return canonical_json(self._signed_fields())", "Séparation de domaine de signature supprimée"),
 ("block.py", "        seen = set()\n", "        seen = set()\n        return\n", "Doublons/signatures non contrôlés dans check_transactions"),
 (B, "tx.chain_id != state.chain_id:", "False:", "chain_id d'une autre chaîne accepté (rejeu inter-chaînes)"),
 (B, "    if state.enforce_chain_id and tx.chain_id is None:", "    if False:", "enforce_chain_id ignoré"),
 (B, "                self.last_dropped.append((tx, str(exc)))\n                continue\n            state = trial\n            kept.append(tx)", "                state = state\n                kept.append(tx)\n                continue\n            state = trial\n            kept.append(tx)", "Mempool : transaction invalide conservée"),
 (B, "            trial = state.copy()\n            try:\n                apply_transaction(tx, trial)\n            except InvalidTransactionError as exc:\n                self.last_dropped", "            trial = state\n            try:\n                apply_transaction(tx, trial)\n            except InvalidTransactionError as exc:\n                self.last_dropped", "Mempool : revalidation sans copie d'état"),
 (B, '            if "chain_id" in data and data["chain_id"] != blocks[0].hash:', "            if False:", "Fichier : chain_id incohérent accepté"),
 ("transaction.py", '        if data["tx_id"] != tx.tx_id:', "        if False:", "Import : tx_id incohérent accepté"),
 ("transaction.py", '        if data["sender_address"] != tx.sender_address:', "        if False:", "Import : sender_address incohérente acceptée"),
 ("transaction.py", "        if self.chain_id is not None:            # champ optionnel", "        if False:            # champ optionnel", "chain_id hors du message signé"),
 ("cli/secrets.py", "    if answer != CONFIRM_WORD:", "    if False:", "Secrets : confirmation explicite ignorée"),
 ("cli/secrets.py", "    finally:                                        # même sur Ctrl+C / fin de saisie\n        c.say(\"Consultation terminée : tous les secrets sont de nouveau masqués.\")", "    finally:\n        pass", "Secrets : message de re-masquage supprimé"),
 ("cli/chain_modes.py", "    if os.path.exists(path) and not c.confirm(", "    if False and not c.confirm(", "Export : écrasement sans confirmation"),
 ("cli/chain_modes.py", "chain_id=s.chain.chain_id)", "chain_id=None)", "CLI : transactions signées sans chain_id"),
 ("cli/session.py", "        if was_active:\n            self.active_id = None", "        if False:\n            self.active_id = None", "Workspace : suppression de l'active laisse une référence"),
 ("cli/session.py", "        if self.identifier_of(session) is not None:", "        if False:", "Workspace : même session enregistrée deux fois"),
 ("cli/workspace_modes.py", "    if c.ask(f\"Pour confirmer, retapez exactement le nom « {session.name} » (Entrée = annuler) : \") != session.name:", "    if False:", "CLI : suppression sans confirmation du nom"),
 ("cli/chain_modes.py", "def ensure_chain(app):\n    \"\"\"\n    Retourne", "def ensure_chain(app):\n    return True\n    \"\"\"\n    Retourne", "CLI : accès sans blockchain active autorisé"),
 ("cli/tx_modes.py", "            res = \"REJETÉE\" if not copy.verify_signature() else \"ACCEPTÉE (anormal)\"", "            res = \"REJETÉE\"", "Option 8 : altération jamais réellement vérifiée"),
 ("cli/menus.py", "        app.console.say(\"\\n(Les secrets éventuellement retrouvés ne sont pas affichés : menu Paramètres, « Afficher temporairement les clés privées ».)\")", "        app.console.say(str(list(app.demo_secrets.values())))", "Démos D : secrets affichés hors consultation explicite"),
 ("cli/performance.py", "    ok = all(c[\"n_tx\"] == n_tx and c[\"verify_calls\"] == n_tx and c[\"distribution\"] == expected[name]", "    ok = all(True", "Partie E : contrôles d'équité désactivés"),
 ("cli/performance.py", "        outliers = [i for i, v in enumerate(samples) if v < low or v > high]", "        outliers = []", "Partie E : valeurs aberrantes non signalées"),
 ("cli/performance.py", "            rng.shuffle(names)", "            pass", "Partie E : ordre des scénarios non aléatoire"),
 ("cli/performance.py", "    if deviation > COHERENCE_TOLERANCE:", "    if False:", "Partie E : cohérence du scénario mixte non contrôlée"),
 ("cli/security_demos.py", "    res[\"ed25519_strict_rejects_s_plus_l\"] = not eddsa.verify(public, me, variant_ed, strict=True)", "    res[\"ed25519_strict_rejects_s_plus_l\"] = True", "Démo 3 : rejet Ed25519 S+L non réellement testé"),
 ("cli/security_demos.py", "    res[\"chain_id_blocks_cross_chain\"] = refused_on(chain_b, signed_a)", "    res[\"chain_id_blocks_cross_chain\"] = True", "Démo 4 : protection chain_id non réellement testée"),
 ("cli/curve_lessons.py", "    return _result(lines, ok, result)\n\n\ndef _addition_big", "    return _result(lines, True, result)\n\n\ndef _addition_big", "Courbes : addition détaillée toujours CORRECTE"),
 ("cli/curve_lessons.py", "        shown.append((\"P + Q = (k1 + k2).G\", fam.equal(result, expected) and fam.equal(result, base_reference(fam, total))))", "        shown.append((\"P + Q = (k1 + k2).G\", True))", "Courbes : (k1 + k2).G non vérifié"),
 ("cli/curve_lessons.py", "    if not (0 <= pt[0] < fam.modulus and 0 <= pt[1] < fam.modulus):", "    if False:", "Courbes : coordonnées hors [0, p-1] acceptées"),
 ("cli/menus.py", "ALGORITHM_CHOICES = {local: n for local, n in enumerate(ALGORITHM_NUMBERS, 2)}", "ALGORITHM_CHOICES = {local: n for local, n in enumerate(ALGORITHM_NUMBERS, 3)}", "Menu Algorithmes : décalage de numérotation"),
 ("cli/crypto_modes.py", "    if not raw:\n        _set_ecdsa_keys(app, ecdsa.generate_private_key())", "    if True:\n        _set_ecdsa_keys(app, ecdsa.generate_private_key())", "Clés ECDSA : clé saisie ignorée"),
 ("cli/session.py", 'Account(f"{AUTO_NAME_PREFIX} {i + 1}", Wallet(', 'Account(["Alice", "Bob", "Carol", "Dave", "Eve", "Frank", "Grace", "Heidi", "Ivan", "Judy"][i], Wallet(', "Config. automatique : noms de démonstration réutilisés"),
 ("cli/tx_modes.py", "        chain_modes.submit_transaction(app, app.last_tx)", "        pass", "Rejeu : la dernière transaction n'est pas soumise"),
 ("cli/tx_modes.py", "    if tx is not None:\n        chain_modes.submit_transaction(app, tx)", "    if tx is not None:\n        pass", "Gestion des transactions : création sans soumission"),
 ("cli/console.py", "lines += [f\"{label:<{label_width}}: {value}\" for label, value in fields]", "lines += [f\"{label:<{label_width}}: {str(value)[:20]}\" for label, value in fields]", "Fiche verticale : valeurs tronquées"),
 ("cli/chain_modes.py", '("Adresse", a.address),\n            (f"Clé publique", a.wallet.public_key_hex)', '("Adresse", a.address[:12]),\n            (f"Clé publique", a.wallet.public_key_hex)', "Fiche de compte : adresse tronquée"),
 ("cli/chain_modes.py", '    show_tx_cards(app, [(tx, "en attente") for tx in s.chain.mempool])', '    show_tx_cards(app, [(tx, "en attente") for tx in s.chain.mempool][:1])', "Mempool : une seule transaction affichée"),
 ("cli/curve_demos.py", "    ok = _same_point(fam, k1 + k2, result)\n", "    ok = True\n", "Démo addition : vérification (k1 + k2)·G toujours correcte"),
 ("cli/curve_modes.py", 'text = "NON EFFECTUÉE" if label.startswith(FEMININE_OPERATIONS) else "NON EFFECTUÉ"', 'text = "NON EFFECTUÉE"', "Courbes : statut au masculin perdu"),
 ("cli/auto_demo.py", 'names = {yacine.address: "Yacine (ECDSA)"', 'names = {yacine.address: "Alice (ECDSA)"', "Démo : ancien nom Alice"),
 ("cli/menus.py", '("Gestion des transactions", mode_manage_transactions),', '("Gestion des transactions", mode_algorithms),', "Menu : mauvais sous-menu de gestion des transactions"),
]
# Mutants de l'interface (cli/) : fichier indiqué par son chemin relatif à la racine du projet.
CLI = [
 ("cli/session.py", "        if not ecdsa.is_valid_private_key(d):", "        if False:", "CLI : plage de la clé ECDSA importée non vérifiée"),
 ("cli/session.py", 'if len(raw) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", raw):', "if False:", "CLI : format de la clé importée non vérifié"),
 ("cli/session.py", "        if not allocations:\n", "        if False:\n", "CLI : offre totale nulle acceptée"),
 ("cli/session.py", "return self.chain.get_nonce(address) + self.pending_count(address)", "return self.chain.get_nonce(address)", "CLI : nonce automatique ignore la mempool"),
 ("cli/session.py", "    if name.lower() in {e.lower() for e in existing}:", "    if False:", "CLI : noms de comptes en double acceptés"),
 ("cli/chain_modes.py", "        if wallet.address in taken_addresses:", "        if False:", "CLI : clé importée en double acceptée"),
 ("cli/chain_modes.py", '    if not c.confirm("Lancer le minage ?", default=True):', "    if False:", "CLI : annulation du minage ignorée"),
 ("cli/chain_modes.py", "        app.session.chain.add_transaction(tx)\n    except", "        app.session.chain.mempool.append(tx)\n    except", "CLI : transaction ajoutée sans validation"),
 ("cli/chain_modes.py", "    copy = Blockchain.from_dict(chain.to_dict())", "    copy = chain", "CLI : le test d'altération modifie la vraie chaîne"),
 ("cli/chain_modes.py", "or int(raw) < 1:", "or int(raw) < 0:", "CLI : montant 0 accepté"),
 ("cli/chain_modes.py", "    if not any(balances):", "    if False:", "CLI : configuration sans fonds acceptée"),
 ("cli/console.py", "                if low <= value <= high:", "                if low <= value:", "CLI : borne haute des saisies non contrôlée"),
 ("cli/console.py", "            if raw.isascii() and raw.isdigit():\n                value", "            if raw.isdigit():\n                value", "CLI : chiffres non ASCII acceptés"),
 ("cli/console.py", "        return 0 if numbered_back and choice == last else choice", "        return choice", "CLI : entrée « Retour » numérotée inopérante"),
 ("cli/menus.py", "        except Exception as exc:", "        except ZeroDivisionError as exc:", "CLI : filet de sécurité du menu supprimé"),
 ("cli/security_demos.py", "k_rec = ((e1 - e2) * mod_inv((s1 - s2) % N, N)) % N\n    d_rec = ((s1 * k_rec - e1) * mod_inv(r1, N)) % N\n    res[\"nonce_recovered\"]", "k_rec = ((e1 + e2) * mod_inv((s1 - s2) % N, N)) % N\n    d_rec = ((s1 * k_rec - e1) * mod_inv(r1, N)) % N\n    res[\"nonce_recovered\"]", "CLI : formule de l'attaque par réutilisation de nonce fausse"),
 ("cli/security_demos.py", "ecdsa.signature_to_bytes((r_tx, N - s_tx)).hex())", "ecdsa.signature_to_bytes((r_tx, s_tx)).hex())", "CLI : la « variante » high-S n'est plus modifiée"),
 ("cli/security_demos.py", "    low, high = 1 << 251, (1 << 252) - 1", "    low, high = 1 << 251, 1 << 250", "CLI : mesure de timing sur deux scalaires de même poids"),
 ("cli/performance.py", 'st["tx_per_s_median"] = n_tx / (st["median"] / 1000)', 'st["tx_per_s_median"] = n_tx * (st["median"] / 1000)', "CLI : débit de validation (médiane) faux"),
 ("cli/performance.py", 'bar = "#" * max(1, round(width * value / top))', 'bar = "#" * max(1, round(width * value))', "CLI : graphique non mis à l'échelle"),
]
M += CLI
CLI_TESTS = ["tests/test_main.py", "tests_blockchain/test_multi_blockchain.py", "tests_blockchain/test_cli_curve_lessons.py", "tests_blockchain/test_cli_main_menu.py", "tests_blockchain/test_cli_console.py", "tests_blockchain/test_cli_modes.py",
             "tests_blockchain/test_cli_security.py", "tests_blockchain/test_cli_performance.py",
             "tests_blockchain/test_demo.py", "tests_blockchain/test_cli_restructure.py", "tests_blockchain/test_cli_curves.py", "tests_blockchain/test_cli_curve_demos.py"]
TESTS = ["tests_blockchain"]

def run(i_m):
    i, (fname, old, new, label) = i_m
    d = tempfile.mkdtemp(prefix=f"mutc{i}_")
    try:
        shutil.copytree(SRC, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.zip"))
        is_cli = "/" in fname
        path = os.path.join(d, fname) if is_cli else os.path.join(d, "blockchain", fname)
        text = open(path, encoding="utf-8").read()
        if text.count(old) != 1:
            return i, label, f"ERREUR: motif trouvé {text.count(old)} fois"
        open(path, "w", encoding="utf-8").write(text.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *(CLI_TESTS if is_cli else TESTS)],
                           cwd=d, capture_output=True, text=True, timeout=900)
        killed = r.returncode != 0
        first = next((l for l in r.stdout.splitlines() if l.startswith("FAILED")), "")
        return i, label, ("TUÉ     " if killed else "SURVIVANT") + "  " + first[:90]
    finally:
        shutil.rmtree(d, ignore_errors=True)

if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=int(sys.argv[1]) if len(sys.argv) > 1 else 4) as ex:
        sel = {int(x) - 1 for x in os.environ.get("MUT", "").split(",") if x}
        items = [(i, m) for i, m in enumerate(M) if not sel or i in sel]
        res = sorted(ex.map(run, items))
    surv = 0
    for i, label, status in res:
        print(f"{i+1:2d}. {label:58s} {status}")
        surv += status.startswith("SURVIVANT") or status.startswith("ERREUR")
    print(f"\n{len(res)-surv}/{len(res)} mutants tués, {surv} survivants/erreurs")
