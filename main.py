"""
Point d'entrée UNIQUE du projet ARMO — M1 SSI (ECDSA / Ed25519 + blockchain pédagogique).

    python main.py                  menu principal (parties A à F, options 1 à 29)
    python main.py --difficulty 4   difficulté de Proof of Work par défaut (1 à 5)
    python main.py --auto           scénario automatique de la partie C, sans menu

Clés privées, graines et nonces sont masqués par défaut ; l'option 27 les révèle temporairement, après
confirmation. Le mode DEBUG permanent (CRYPTO_DEBUG) n'existe plus. Version pédagogique : voir README.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from blockchain import BlockchainError  # noqa: E402
from cli.auto_demo import run_demo  # noqa: E402,F401
from cli.menus import App  # noqa: E402


def configure_console():
    """Force l'UTF-8 sur stdout/stdin (consoles Windows)."""
    for stream in (sys.stdout, sys.stdin):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main(argv=None, console=None):
    parser = argparse.ArgumentParser(description="ARMO — ECDSA / EdDSA / blockchain : menu principal")
    parser.add_argument("--difficulty", type=int, default=3, help="difficulté de la Proof of Work (1 à 5, défaut 3)")
    parser.add_argument("--auto", action="store_true", help="exécute le scénario automatique sans menu")
    args = parser.parse_args(argv)
    if not 1 <= args.difficulty <= 5:
        parser.error("--difficulty doit être compris entre 1 et 5")
    if os.environ.get("CRYPTO_DEBUG"):
        print("Note : CRYPTO_DEBUG est ignoré (mode DEBUG supprimé). Utilisez l'option 27 du menu.")
    try:
        if args.auto:
            run_demo(args.difficulty)
            return 0
        return App(console=console, difficulty=args.difficulty).run()
    except (BlockchainError, ValueError) as exc:
        print(f"Erreur : {exc}")
        return 1


if __name__ == "__main__":
    configure_console()
    sys.exit(main())
