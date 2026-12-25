"""Point d'entrée de compatibilité : délègue à ``main.py`` (menu unique). Utilisez de préférence ``python main.py``."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cli.auto_demo import run_demo  # noqa: E402,F401  (ré-exporté : utilisé par les tests)
from main import configure_console, main  # noqa: E402

if __name__ == "__main__":
    configure_console()
    sys.exit(main())
