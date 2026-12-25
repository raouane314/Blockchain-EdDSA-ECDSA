"""Options 28 et 29 : informations sur le projet et sur l'environnement."""

import datetime
import importlib.metadata
import os
import platform
import sys

from benchmarks import benchmark

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _version(name):
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "non installé"


def mode_project_info(app):
    c = app.console
    c.title("INFORMATIONS SUR LE PROJET")
    c.say("Projet ARMO — M1 SSI : signatures numériques et blockchain pédagogique.\n"
          "  A. Couche cryptographique écrite from scratch : ECDSA (secp256k1, RFC 6979, Low-S) et Ed25519 (RFC 8032).\n"
          "  B. Transactions signées (ECDSA ou EdDSA, format canonique, TX_ID).\n"
          "  C. Blockchain : blocs, Merkle, Proof of Work, mempool, nonces, soldes, export JSON.\n"
          "  D. Démonstrations de sécurité (nonce, malléabilité, rejeu, EdDSA).\n"
          "  E. Évaluation des performances.\n"
          "Les bibliothèques ne servent que de référence/comparaison.\n"
          "Version PÉDAGOGIQUE : non constante en temps, non destinée à la production ni au stockage sûr de clés.")
    c.pause()


def mode_environment_info(app):
    c = app.console
    c.title("ENVIRONNEMENT ET BIBLIOTHÈQUES")
    c.say(f"  Date                : {datetime.datetime.now():%Y-%m-%d %H:%M}\n"
          f"  Python              : {platform.python_version()} ({platform.python_implementation()})\n"
          f"  Système             : {platform.system()} {platform.release()} ({platform.machine()})\n"
          f"  cryptography        : {_version('cryptography')}\n"
          f"  pytest              : {_version('pytest')}\n"
          f"  Encodage sortie     : {getattr(sys.stdout, 'encoding', '?')}\n"
          f"  Dossier du projet   : {ROOT}\n"
          f"  Répétitions bench   : rapide {benchmark.FAST_REPEAT_SCRATCH}/{benchmark.FAST_REPEAT_REFERENCE}, "
          f"complet {benchmark.DEFAULT_REPEAT_SCRATCH}/{benchmark.DEFAULT_REPEAT_REFERENCE} (from scratch/référence)")
    c.pause()
