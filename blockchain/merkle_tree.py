"""
Arbre de Merkle (SHA-256) — module indépendant : il manipule uniquement des identifiants de
transaction (chaînes hexadécimales de 64 caractères), jamais les transactions elles-mêmes.

Rôle : résumer N transactions en UNE empreinte (la racine). Modifier, ajouter, retirer ou
réordonner une transaction change la racine. Une « preuve de Merkle » permet de vérifier qu'une
transaction appartient à un bloc avec seulement log2(N) hashes, sans connaître les autres.

CONVENTIONS (documentées, car chaque blockchain a les siennes) :

 1. Hash de feuille : SHA-256( 0x00 ‖ TX_ID en octets ).
 2. Hash de nœud    : SHA-256( 0x01 ‖ hash_gauche ‖ hash_droit ).
    Les préfixes 0x00 / 0x01 (séparation de domaine, comme dans la RFC 6962) empêchent de faire
    passer un nœud interne pour une feuille (attaque de « seconde préimage »).
 3. Nombre IMPAIR de nœuds à un niveau : le DERNIER nœud est DUPLIQUÉ (il est apparié avec
    lui-même), comme dans Bitcoin.
 4. Aucune transaction : la racine vaut SHA-256( b"" ).

AVERTISSEMENT SUR LA DUPLICATION (CVE-2012-2459 dans Bitcoin) : avec la convention 3, les listes
[a, b, c] et [a, b, c, c] ont la MÊME racine. Au niveau de l'arbre c'est inévitable ; la
blockchain l'empêche en rejetant tout bloc qui contient deux fois la même transaction
(contrôle de duplication, voir blockchain.py).
"""

from .utils import is_lower_hex, sha256_bytes

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

LEFT = "left"      # le frère se trouve à gauche du nœud courant
RIGHT = "right"    # le frère se trouve à droite du nœud courant


def empty_root():
    """Racine d'un arbre sans transaction : SHA-256 de la chaîne vide."""
    return sha256_bytes(b"").hex()


def leaf_hash(tx_id_hex):
    """Hash d'une feuille : SHA-256( 0x00 ‖ TX_ID )."""
    if not is_lower_hex(tx_id_hex, 32):
        raise ValueError("Un identifiant de transaction est un hexadécimal minuscule de 64 caractères")
    return sha256_bytes(LEAF_PREFIX + bytes.fromhex(tx_id_hex)).hex()


def node_hash(left_hex, right_hex):
    """Hash d'un nœud interne : SHA-256( 0x01 ‖ gauche ‖ droite )."""
    return sha256_bytes(NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hex()


def build_levels(tx_ids):
    """
    Construit tous les niveaux de l'arbre. ``levels[0]`` = hashes des feuilles, ``levels[-1]`` =
    [racine]. Un niveau impair est complété par la duplication de son dernier nœud avant d'être
    regroupé par paires (la copie n'est pas stockée dans le niveau).
    """
    if not tx_ids:
        return [[empty_root()]]
    level = [leaf_hash(t) for t in tx_ids]
    levels = [level]
    while len(level) > 1:
        padded = level + [level[-1]] if len(level) % 2 == 1 else level
        level = [node_hash(padded[i], padded[i + 1]) for i in range(0, len(padded), 2)]
        levels.append(level)
    return levels


def merkle_root(tx_ids):
    """Racine de Merkle d'une liste ordonnée d'identifiants de transaction."""
    return build_levels(tx_ids)[-1][0]


def merkle_proof(tx_ids, index):
    """
    Preuve d'inclusion de la transaction n° ``index`` : liste de (hash_frère, côté) de la feuille
    jusqu'à la racine. Si le nœud est le dernier d'un niveau impair, son frère est lui-même.
    """
    if not tx_ids:
        raise ValueError("Impossible de prouver l'inclusion dans un arbre vide")
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(tx_ids):
        raise IndexError("Indice de transaction hors limites")
    proof = []
    for level in build_levels(tx_ids)[:-1]:
        sibling_index = index ^ 1                      # le frère d'un nœud pair est le suivant, et inversement
        if sibling_index >= len(level):                # dernier nœud d'un niveau impair : dupliqué
            sibling_index = index
        side = RIGHT if index % 2 == 0 else LEFT
        proof.append((level[sibling_index], side))
        index //= 2
    return proof


def verify_merkle_proof(tx_id_hex, proof, root_hex):
    """
    Vérifie qu'un identifiant de transaction appartient à l'arbre de racine ``root_hex``.
    Recalcule la racine à partir de la feuille et des frères. Retourne True/False, sans exception.
    """
    try:
        if not is_lower_hex(root_hex, 32):
            return False
        current = leaf_hash(tx_id_hex)
        for sibling, side in proof:
            if not is_lower_hex(sibling, 32):
                return False
            if side == RIGHT:
                current = node_hash(current, sibling)
            elif side == LEFT:
                current = node_hash(sibling, current)
            else:
                return False
        return current == root_hex
    except (ValueError, TypeError):
        return False


class MerkleTree:
    """Petit objet pratique regroupant les niveaux, la racine et les preuves d'un ensemble de TX_ID."""

    def __init__(self, tx_ids):
        self.tx_ids = list(tx_ids)
        self.levels = build_levels(self.tx_ids)
        self.root = self.levels[-1][0]

    def proof(self, index):
        """Preuve d'inclusion de la transaction n° ``index``."""
        return merkle_proof(self.tx_ids, index)

    def verify(self, tx_id_hex, proof):
        """Vérifie une preuve par rapport à la racine de CET arbre."""
        return verify_merkle_proof(tx_id_hex, proof, self.root)
