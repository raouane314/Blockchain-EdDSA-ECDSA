"""
Entrées/sorties de l'interface : saisies validées, menus, messages.

Les fonctions d'entrée et de sortie sont injectables (``input_fn``, ``out``) afin que les tests puissent
simuler un utilisateur. Fin de saisie (Ctrl+D / Ctrl+Z) ou Ctrl+C = demande de sortie propre
(``QuitRequested``) : aucune boucle infinie n'est possible si les entrées s'épuisent.
"""

import getpass

LINE = "=" * 50


def _is_number(text):
    return text.replace(",", "").replace(".", "", 1).isdigit()


class QuitRequested(Exception):
    """L'utilisateur a fermé l'entrée (Ctrl+D / Ctrl+Z) ou interrompu le programme (Ctrl+C)."""


class Console:
    """Dialogue avec l'utilisateur."""

    def __init__(self, input_fn=input, out=print, secret_fn=getpass.getpass):
        self._input = input_fn
        self._secret = secret_fn
        self.say = out

    # --- affichage -----------------------------------------------------------------------------

    def title(self, text):
        self.say("\n" + LINE + f"\n {text}\n" + LINE)

    def section(self, text):
        self.say(f"\n--- {text} ---")

    def error(self, text):
        self.say(f"  [!] {text}")

    def ok(self, text):
        self.say(f"  [OK] {text}")

    # --- saisies -------------------------------------------------------------------------------

    def ask(self, prompt):
        """Lit une ligne (espaces de début/fin retirés)."""
        try:
            return self._input(prompt).strip()
        except (EOFError, KeyboardInterrupt) as exc:
            raise QuitRequested() from exc

    def prompt(self, prompt, default=None):
        """Texte libre ; Entrée seule = ``default`` (affiché entre crochets). Retourne None si vide et sans défaut."""
        suffix = f" [{default}]" if default not in (None, "") else ""
        value = self.ask(f"{prompt}{suffix} : ")
        return value if value else default

    def ask_secret(self, prompt):
        """Saisie masquée (rien n'est affiché à l'écran) : pour les clés privées."""
        try:
            return self._secret(prompt).strip()
        except (EOFError, KeyboardInterrupt) as exc:
            raise QuitRequested() from exc

    def ask_int(self, prompt, low, high, default=None):
        """Entier entre ``low`` et ``high`` inclus ; Entrée seule = ``default`` s'il existe. Redemande si invalide."""
        suffix = f" [{default}]" if default is not None else ""
        while True:
            raw = self.ask(f"{prompt} ({low}-{high}){suffix} : ")
            if raw == "" and default is not None:
                return default
            if raw.isascii() and raw.isdigit():
                value = int(raw)
                if low <= value <= high:
                    return value
            self.error(f"Entrée invalide : entier entre {low} et {high} attendu.")

    def ask_text(self, prompt, validator, default=None):
        """Texte validé par ``validator(texte)`` (retourne le texte nettoyé ou lève ValueError)."""
        while True:
            raw = self.ask(prompt)
            if raw == "" and default is not None:
                return default
            try:
                return validator(raw)
            except ValueError as exc:
                self.error(str(exc))

    def confirm(self, prompt, default=False):
        """Question oui/non (o/n). Entrée seule = valeur par défaut."""
        hint = "[O/n]" if default else "[o/N]"
        while True:
            raw = self.ask(f"{prompt} {hint} : ").lower()
            if raw == "":
                return default
            if raw in ("o", "oui", "y", "yes"):
                return True
            if raw in ("n", "non", "no"):
                return False
            self.error("Répondez par o (oui) ou n (non).")

    def pause(self):
        self.ask("\nAppuyez sur Entrée pour continuer... ")

    def menu(self, title, entries, zero_label="Retour", numbered_back=None):
        """
        Affiche un menu numéroté et retourne le numéro choisi (0 = retour / quitter). ``entries`` : libellés numérotés
        à partir de 1. Si ``numbered_back`` est donné, ce libellé est ajouté comme DERNIÈRE entrée numérotée (ex. « 6.
        Retour au menu principal ») et renvoie 0 ; sinon l'entrée 0 porte ``zero_label``. Redemande si invalide.
        """
        lines = ["", LINE, f"  {title}", LINE, ""]
        lines += [f"{i}. {label}" for i, label in enumerate(entries, 1)]
        last = len(entries) + (1 if numbered_back else 0)
        if numbered_back:
            lines.append(f"{last}. {numbered_back}")
        else:
            lines.append(f"0. {zero_label}")
        lines += ["", LINE]
        self.say("\n".join(lines))
        choice = self.ask_int("Votre choix", 0 if not numbered_back else 1, last)
        return 0 if numbered_back and choice == last else choice

    def card(self, title, fields, width=40):
        """
        Fiche verticale pour les informations longues (adresses, clés publiques, signatures, hash) : une ligne par
        champ, valeur COMPLÈTE (jamais tronquée), quelle que soit la largeur du terminal. ``fields`` : [(libellé, valeur)].
        """
        bar = "=" * width
        label_width = max([17] + [len(label) for label, _ in fields])
        lines = ["", bar, title, bar]
        lines += [f"{label:<{label_width}}: {value}" for label, value in fields]
        lines.append(bar)
        self.say("\n".join(lines))

    def table(self, headers, rows):
        """Tableau texte aligné (nombres à droite, texte à gauche)."""
        rows = [[str(c) for c in row] for row in rows]
        widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
        line = "+-" + "-+-".join("-" * w for w in widths) + "-+"

        def fmt(cells):                                   # nombres à droite, texte à gauche
            return "| " + " | ".join(c.rjust(w) if _is_number(c) else c.ljust(w)
                                      for c, w in zip(cells, widths)) + " |"
        self.say("\n".join([line, fmt(headers), line] + [fmt(r) for r in rows] + [line]))
