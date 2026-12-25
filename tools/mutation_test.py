"""
Test de mutation : prouve que la suite de tests détecte réellement les erreurs.

Pour chaque « mutant », on injecte volontairement UN bug dans une copie du projet (borne de
r ou de s supprimée, clamping faux, formule de la courbe fausse, etc.), puis on lance pytest.
Si au moins un test échoue, le mutant est « tué » (le bug est détecté) ; sinon c'est un
« survivant » : soit un mutant équivalent (même comportement observable), soit un test manquant.

Usage :  python tools/mutation_test.py [nb_processus]      (environ 2 à 4 minutes)
         MUT=2,8,11 python tools/mutation_test.py          (seulement certains mutants)
Le projet d'origine n'est jamais modifié : chaque mutant est testé dans une copie temporaire.
"""
import os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = [
 ("ecdsa.py", "1 <= r < N and 1 <= s < N", "0 <= r < N and 0 <= s < N", "ECDSA: bornes r,s ouvertes à 0"),
 ("ecdsa.py", "1 <= r < N and 1 <= s < N", "1 <= r < N and 1 <= s", "ECDSA: borne haute de s supprimée"),
 ("ecdsa.py", "if low_s and s > N // 2:", "if False:", "ECDSA: low-S désactivé"),
 ("ecdsa.py", "u2 = (r * w) % N", "u2 = (s * w) % N", "ECDSA: u2 faux"),
 ("ecdsa.py", "s = (mod_inv(k, N) * (e + r * d)) % N", "s = (mod_inv(k, N) * (e - r * d)) % N", "ECDSA: s = k^-1(e - rd)"),
 ("ecdsa.py", "v = b\"\\x01\" * 32", "v = b\"\\x02\" * 32", "RFC6979: V initial faux"),
 ("ecdsa.py", "k = _hmac_sha256(k, v + b\"\\x01\" + x + h1_octets)", "k = _hmac_sha256(k, v + b\"\\x00\" + x + h1_octets)", "RFC6979: étape f (0x01) faussée"),
 ("ecdsa.py", "        if not is_valid_public_key(q, check_order=False):\n            return False\n        e = hash_message", "        e = hash_message", "ECDSA: clé publique non validée à la vérification"),
 ("ecdsa.py", "if point is ec.INFINITY:\n            return False\n        return point[0]", "return point[0]", "ECDSA: pas de test du point à l'infini"),
 ("ecdsa.py", "if require_low_s and s > N // 2:", "if False:", "ECDSA: require_low_s ignoré"),
 ("eddsa.py", "if S >= L:", "if S > L:", "Ed25519: borne S (S = L accepté)"),
 ("eddsa.py", "if S >= L:", "if False:", "Ed25519: plage de S non vérifiée"),
 ("eddsa.py", "a[31] |= 64", "a[31] |= 0", "Ed25519: clamping bit 254"),
 ("eddsa.py", "a[0] &= 248", "a[0] &= 255", "Ed25519: clamping bits faibles"),
 ("eddsa.py", "a[31] &= 127", "a[31] &= 255", "Ed25519: clamping bit 255"),
 ("eddsa.py", "strict and (is_small_order(A_point) or is_small_order(R_point))", "strict and is_small_order(R_point)", "Ed25519: A petit ordre accepté"),
 ("eddsa.py", "strict and (is_small_order(A_point) or is_small_order(R_point))", "strict and is_small_order(A_point)", "Ed25519: R petit ordre accepté"),
 ("eddsa.py", "if (x & 1) != sign:", "if (x & 1) == sign:", "Ed25519: bit de signe de x inversé"),
 ("eddsa.py", "    if y >= P:\n        return None\n    x2", "    x2", "Ed25519: y non canonique accepté"),
 ("eddsa.py", "k = _hash_to_scalar(signature[:32] + public + message)", "k = _hash_to_scalar(signature[:32] + message)", "Ed25519: A absent du hash k"),
 ("eddsa.py", "return None if sign else 0", "return 0", "Ed25519: x=0 avec signe 1 accepté"),
 ("eddsa.py", "r = _hash_to_scalar(prefix + message)", "r = _hash_to_scalar(message)", "Ed25519: préfixe absent du nonce"),
 ("eddsa.py", "S = (r + k * a) % L", "S = (r + k * a) % P", "Ed25519: S mod p au lieu de L"),
 ("elliptic_curve.py", "            if (y1 + y2) % p == 0:\n                return INFINITY", "            if False:\n                return INFINITY", "Weierstrass: P + (-P) mal géré (affine)"),
 ("elliptic_curve.py", "        if not (0 <= x < self.p and 0 <= y < self.p):\n            return False", "        pass", "Weierstrass: plage des coordonnées ignorée"),
 ("elliptic_curve.py", "            if k & 1:\n                result = self._add(result, addend)", "            if k & 2:\n                result = self._add(result, addend)", "Weierstrass: Double-and-Add affine faux"),
 ("elliptic_curve.py", "lam = ((3 * x * x + self.a) * mod_inv(2 * y, p)) % p", "lam = ((3 * x * x + self.a) * mod_inv(y, p)) % p", "Weierstrass: pente du doublement fausse"),
 ("elliptic_curve.py", "        if y == 0:\n            return INFINITY\n        p = self.p", "        p = self.p", "Weierstrass: y=0 non géré (affine)"),
 ("elliptic_curve.py", "B = 7", "B = 8", "secp256k1: paramètre b faux"),
 ("elliptic_curve.py", "        if z == 0 or y == 0:\n            return (1, 1, 0)", "        if z == 0:\n            return (1, 1, 0)", "Jacobien: doublement avec y=0 non géré"),
 ("elliptic_curve.py", "m = (3 * x * x + self.a * pow(z, 4, p)) % p", "m = (3 * x * x + self.a * pow(z, 2, p)) % p", "Jacobien: terme a·Z⁴ faux"),
 ("elliptic_curve.py", "return self._jac_double(p1) if s1 == s2 else (1, 1, 0)", "return self._jac_double(p1)", "Jacobien: P + (-P) non géré"),
 ("elliptic_curve.py", "x3 = (r * r - hhh - 2 * v) % p", "x3 = (r * r - hhh - v) % p", "Jacobien: addition x3 fausse"),
 ("elliptic_curve.py", "        if z1 == 0:\n            return p2", "        if z1 == 0:\n            return p1", "Jacobien: neutre à gauche mal géré"),
 ("elliptic_curve.py", "table = {(1, 0): j1, (0, 1): j2, (1, 1): j12}", "table = {(1, 0): j1, (0, 1): j2, (1, 1): j1}", "Shamir: entrée P1+P2 fausse"),
 ("elliptic_curve.py", "if (k >> i) & 1:\n                result = self._jac_add(result, self._to_jac(table[i]))", "if (k >> i) & 2:\n                result = self._jac_add(result, self._to_jac(table[i]))", "base_mult: lecture des bits fausse"),
 ("elliptic_curve.py", "        if k < 0:\n            k, point = -k, self.neg(point)", "        if k < 0:\n            k = -k", "Weierstrass: scalaire négatif mal géré"),
 ("elliptic_curve.py", "raise InvalidCurveError(\"Courbe singulière : 4a³ + 27b² ≡ 0 (mod p)\")", "pass", "Weierstrass: courbe singulière acceptée"),
 ("eddsa.py", "    d = (-a) % P\n    e = ((x1 + y1)", "    d = a % P\n    e = ((x1 + y1)", "Ed25519: doublement dédié (D = -A) faux"),
 ("eddsa.py", "if (k >> i) & 1:\n            result = point_add(result, _BASE_TABLE[i])", "if (k >> i) & 2:\n            result = point_add(result, _BASE_TABLE[i])", "Ed25519: base_mult bits faux"),
 ("eddsa.py", "left = base_mult(COFACTOR * S)", "left = base_mult(S)", "Ed25519: cofacteur oublié (base_mult)"),
 ("curve_modes.py", "        return eddsa.to_affine(eddsa.point_neg(self._ext(pt)))", "        return (pt[0], (-pt[1]) % eddsa.P)", "Ed25519 (CLI): opposé façon Weierstrass"),
 ("curve_modes.py", "    group_multiple = eddsa.COFACTOR * eddsa.L", "    group_multiple = eddsa.L", "Ed25519 (CLI): cofacteur 8 oublié"),
 ("curve_modes.py", "    def is_neutral(self, pt):\n        return pt == (0, 1)", "    def is_neutral(self, pt):\n        return pt == (0, 0)", "Ed25519 (CLI): neutre faux"),
 ("modular_arithmetic.py", "if g != 1:", "if g < 0:", "mod_inv: non-inversibilité ignorée"),
 ("modular_arithmetic.py", "old_t - q * t", "old_t + q * t", "Euclide étendu: coefficient t faux"),
 ("modular_arithmetic.py", "        if exp & 1:", "        if exp & 2:", "mod_pow: square-and-multiply faux"),
 ("modular_arithmetic.py", "return (a - b) % n", "return (b - a) % n", "mod_sub inversé"),
]
FILES = {"ecdsa.py": "crypto_layer", "eddsa.py": "crypto_layer",
         "elliptic_curve.py": "crypto_layer", "modular_arithmetic.py": "crypto_layer", "curve_modes.py": "cli"}
TESTS = ["tests/test_ecdsa.py", "tests/test_eddsa.py", "tests/test_elliptic_curve.py",
         "tests/test_modular_arithmetic.py", "tests/test_official_vectors.py", "tests/test_reference.py",
         "tests/test_fast_arithmetic.py", "tests_blockchain/test_cli_curves.py"]

def run(i_m):
    i, (fname, old, new, label) = i_m
    d = tempfile.mkdtemp(prefix=f"mut{i}_")
    try:
        shutil.copytree(SRC, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.zip"))
        path = os.path.join(d, FILES[fname], fname)
        text = open(path, encoding="utf-8").read()
        if text.count(old) != 1:
            return i, label, f"ERREUR: motif trouvé {text.count(old)} fois"
        open(path, "w", encoding="utf-8").write(text.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *TESTS],
                           cwd=d, capture_output=True, text=True, timeout=600)
        killed = r.returncode != 0
        first = next((l for l in r.stdout.splitlines() if l.startswith("FAILED")), "")
        return i, label, ("TUÉ     " if killed else "SURVIVANT") + "  " + first[:90]
    finally:
        shutil.rmtree(d, ignore_errors=True)

if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=int(sys.argv[1]) if len(sys.argv) > 1 else 4) as ex:
        sel = {int(x)-1 for x in os.environ.get('MUT','').split(',') if x}
        items = [(i, m) for i, m in enumerate(M) if not sel or i in sel]
        res = sorted(ex.map(run, items))
    surv = 0
    for i, label, status in res:
        print(f"{i+1:2d}. {label:55s} {status}")
        surv += status.startswith("SURVIVANT") or status.startswith("ERREUR")
    print(f"\n{len(res)-surv}/{len(res)} mutants tués, {surv} survivants/erreurs")
    print("Survivants équivalents connus : #1 (bornes r, s >= 0 au lieu de >= 1) et #9 (point à l'infini) : le code en\n"
          "aval lève une exception rattrapée et renvoie le même False ; #30 (doublement jacobien avec y = 0) : la formule\n"
          "générale donne déjà Z = 0, donc le point à l'infini.")
