"""Fixtures communes aux tests de la blockchain (partie C)."""

import pytest

from blockchain import Block, Blockchain, Wallet, mine

TS0 = 1_700_000_000          # horodatage fixe : les tests sont reproductibles


@pytest.fixture(scope="session")
def alice():
    return Wallet("ECDSA")


@pytest.fixture(scope="session")
def bob():
    return Wallet("EdDSA")


@pytest.fixture(scope="session")
def carol():
    return Wallet("ECDSA")


@pytest.fixture(scope="session")
def dave():
    return Wallet("EdDSA")


@pytest.fixture
def bc(alice, bob, carol):
    """Blockchain neuve (difficulté 2) : Alice 100, Bob 80, Carol 50 ; Dave n'a rien."""
    return Blockchain({alice.address: 100, bob.address: 80, carol.address: 50},
                      difficulty=2, genesis_timestamp=TS0)


def forge_block(chain, transactions, timestamp=None, mine_it=True, **overrides):
    """
    Fabrique à la main un bloc à la suite de la chaîne (sans passer par la mempool), pour pouvoir
    y glisser des défauts. ``overrides`` remplace des attributs APRÈS construction ; le bloc est ensuite
    re-miné (hash et preuve de travail cohérents) afin que SEUL le défaut introduit soit détecté.
    """
    prev = chain.last_block
    block = Block(prev.index + 1, TS0 + 100 * (prev.index + 1) if timestamp is None else timestamp,
                  transactions, prev.hash, chain.difficulty)
    for name, value in overrides.items():
        setattr(block, name, value)
    if mine_it:
        mine(block)
    return block


def snapshot(chain):
    """Instantané comparable de l'état d'une chaîne (pour vérifier l'atomicité)."""
    return (len(chain.chain), chain.get_balances(), dict(chain._state.nonces),
            set(chain._state.tx_ids), len(chain.mempool))


# --- Interface en ligne de commande : utilisateur simulé -----------------------------------------------------------------

def scripted_app(inputs, difficulty=1, out=None, legacy=True):
    """
    App de menus pilotée par une liste de saisies (``input`` ET saisie masquée lisent la même liste).
    Quand la liste est épuisée, la saisie « se ferme » (EOF) : l'application quitte proprement.
    ``legacy=True`` : les numéros plats 1 à 29 du menu principal sont traduits en partie + numéro local
    (voir ``legacy_menu.py``) ; ``legacy=False`` : saisies envoyées telles quelles au vrai menu à deux niveaux.
    Retourne (app, lignes_affichées).
    """
    from cli.console import Console
    from cli.menus import App
    from legacy_menu import make_reader
    queue, lines = list(inputs), [] if out is None else out
    holder = [None]
    if legacy:
        read = make_reader(queue, lines, holder)
    else:
        def read(prompt=""):
            lines.append(f"{prompt}")
            if not queue:
                raise EOFError
            return str(queue.pop(0))
    console = Console(input_fn=read, out=lines.append, secret_fn=read)
    app = App(console, difficulty=difficulty)
    holder[0] = app
    return app, lines
