"""
Aide de TESTS : lecteur de saisies pour d'anciens scripts à numérotation plate (options 1 à 31).

Au niveau du menu principal, un numéro plat devient « numéro de partie » puis « numéro local » ; au retour dans le
sous-menu, « 0 » est injecté automatiquement. L'interface réelle n'a AUCUN raccourci de ce type.
"""


def make_reader(queue, lines, app_holder):
    mapping = {"1": (["1", "1"], 1), "30": (["1", "2"], 1)}   # numéro plat -> (chemin dans les menus, niveaux à remonter)
    for n, local in ((2, 2), (3, 3), (4, 4), (5, 5), (6, 6), (36, 7), (37, 8), (38, 9)):   # Algorithmes : numéros affichés 2 à 9
        mapping[str(n)] = (["1", "3", str(local)], 2)
    for n, local in ((10, 1), (11, 2), (32, 3), (33, 4), (35, 6)):            # Gestion : démonstration, création, liste...
        mapping[str(n)] = (["2", str(local)], 1)
    mapping["34"] = (["2", "5"], 0)                                           # « Gérer une blockchain »
    for n, local in ((12, 1), (14, 3), (15, 4), (16, 5)):                     # Blockchain ACTIVE > comptes, minage...
        mapping[str(n)] = (["2", "5", str(local)], 2)
    mapping["13"] = (["2", "5", "2"], 0)           # ancien « Effectuer des transactions » : sous-menu traduit ci-dessous
    for n, local in ((7, 1), (8, 2), (9, 4), (31, 5)):                        # Active > Gestion des transactions
        mapping[str(n)] = (["2", "5", "2", str(local)], 3)
    for part, numbers in ((3, range(17, 22)), (4, range(22, 27)), (5, range(27, 30))):
        for local, n in enumerate(numbers, 1):
            mapping[str(n)] = ([str(part), str(local)], 1)
    old_submenu = {"1": "1", "2": "3", "3": "5", "0": "0"}   # ancien sous-menu 13 : 1 créer, 2 mempool, 3 rejeu
    state = {"pending": [], "back": 0, "old13": 0}

    def read(prompt=""):
        lines.append(f"{prompt}")
        level = getattr(app_holder[0], "level", None)
        if level in ("part", "sub") and state["back"] and not state["pending"]:
            state["back"] -= 1                     # retour automatique vers le menu principal après l'action
            return "0"
        if state["old13"] == 2 and level in ("sub", "part") and not state["pending"]:
            state["old13"] = 1                     # l'ancien « 0 » (quitter le sous-menu 13) : remonter menu actif puis partie
            return "0"
        if state["old13"] == 1 and level == "part" and not state["pending"]:
            state["old13"] = 0
            return "0"
        if state["pending"]:
            return state["pending"].pop(0)
        if not queue:
            raise EOFError
        raw = str(queue.pop(0))
        if level == "main" and raw in mapping:
            path, depth = mapping[raw]
            state["pending"] = path[1:]
            state["back"] = depth
            state["old13"] = 3 if raw == "13" else 0
            return path[0]
        if state["old13"] == 3 and level == "sub":
            if old_submenu.get(raw, raw) == "0":
                state["old13"] = 2                 # script : « 0 » = quitter l'ancien sous-menu 13
            return old_submenu.get(raw, raw)
        return raw
    return read
