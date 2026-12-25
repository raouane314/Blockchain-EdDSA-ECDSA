"""Test de la démonstration complète (les 13 étapes + attaques)."""

import subprocess
import sys
from pathlib import Path

from demo_blockchain import run_demo

ROOT = Path(__file__).resolve().parent.parent


def test_run_demo_results():
    lines = []
    r = run_demo(difficulty=2, out=lines.append)
    assert r["ecdsa_ok"] and r["eddsa_ok"] and r["merkle_proof_ok"] and r["chain_valid"]
    assert r["tampered_signature_ok"] is False and r["tampered_rejected"] and r["replay_rejected"]
    assert r["tampered_chain_valid"] is False and r["original_still_valid"]
    assert r["initial_supply"] == r["final_supply"]
    text = "\n".join(map(str, lines))
    assert "clé privée" not in text.lower() or "jamais" in text.lower()


def run_script(args, stdin_text="", timeout=120):
    return subprocess.run([sys.executable, str(ROOT / "demo_blockchain.py"), *args], input=stdin_text,
                          capture_output=True, text=True, encoding="utf-8", timeout=timeout, cwd=ROOT)


def test_demo_script_auto_mode_runs():
    proc = run_script(["--auto", "--difficulty", "2"])
    assert proc.returncode == 0, proc.stderr
    assert "Fin de la démonstration" in proc.stdout and "Chaîne valide : True" in proc.stdout


def test_demo_script_opens_the_menu_and_quits():
    proc = run_script(["--difficulty", "1"], "4\n0\n0\n")
    assert proc.returncode == 0, proc.stderr
    assert "BLOCKCHAIN ECDSA / EdDSA" in proc.stdout and "Au revoir" in proc.stdout
    assert "5. Débit de validation de la blockchain" in proc.stdout and "4. ÉVALUATION DES PERFORMANCES" in proc.stdout


def test_demo_script_menu_survives_closed_input():
    proc = run_script([], "")                        # stdin vide : fin de saisie immédiate, sortie propre
    assert proc.returncode == 0 and "Au revoir" in proc.stdout and "Traceback" not in proc.stderr


def test_demo_script_menu_session_through_stdin():
    stdin = "\n".join(["2", "2", "1", "2", "1", "", "", "5", "2", "1", "1", "2", "5", "", "", "0", "3", "", "", "4", "", "", "0", "0", "0"]) + "\n"
    proc = run_script(["--difficulty", "1"], stdin)
    assert proc.returncode == 0, proc.stderr
    assert "CHAÎNE VALIDE (2 blocs" in proc.stdout and "Bloc 1 miné et ajouté" in proc.stdout


def test_demo_script_is_a_thin_wrapper_of_main():
    import demo_blockchain
    import main
    assert demo_blockchain.main is main.main
    assert "SSI" in run_script([], "0\n").stdout


def test_demo_script_rejects_out_of_range_difficulty():
    proc = run_script(["--difficulty", "9"])
    assert proc.returncode == 2 and "entre 1 et 5" in proc.stderr
