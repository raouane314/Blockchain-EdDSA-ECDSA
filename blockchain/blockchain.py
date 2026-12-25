"""
Blockchain : chaîne de blocs, mempool, minage et validation complète.

CONVENTIONS (appliquées partout) :

 * Compte = adresse (SHA-256 de « type:clé publique »). Les soldes et nonces sont indexés par adresse.
 * NONCE DE COMPTE : chaque compte commence à 0. La prochaine transaction d'un compte doit porter
   EXACTEMENT son nonce courant, qui augmente de 1 à chaque transaction confirmée. Le premier
   nonce valide est donc 0, puis 1, 2, ... sans trou ni répétition.
 * SOLDES : jamais fournis par l'utilisateur. Ils sont calculés uniquement à partir des allocations du
   bloc Genesis et des transactions des blocs validés. Pas de récompense de minage, pas de frais :
   la somme totale des soldes reste constante (on peut le vérifier).
 * DIFFICULTÉ : fixe, identique pour tous les blocs ; le Genesis a la difficulté 0.
 * Les transactions d'un bloc sont appliquées DANS L'ORDRE du bloc.

VALIDATION D'UN BLOC (dans cet ordre, du moins coûteux au plus coûteux) :
   1. index = index précédent + 1            2. previous_hash = hash du bloc précédent
   3. hash recalculé = hash enregistré       4. preuve de travail (et difficulté de la chaîne)
   5. racine de Merkle recalculée = enregistrée
   6-7. chaque transaction : format valide puis signature valide (algorithme choisi par signature_type)
   8. nonce de compte attendu        9. solde suffisant
  10. pas de double dépense (nonce déjà consommé, ou solde déjà dépensé)
  11. pas de transaction dupliquée (dans le bloc ni déjà confirmée)

ATOMICITÉ : le bloc est validé sur une COPIE de l'état. Au moindre défaut, une exception est levée et
l'état réel (soldes, nonces) n'est pas modifié ; il n'est remplacé qu'après validation complète.
"""

import json

from .block import Block
from .errors import (BlockchainError, InvalidBlockError, InvalidChainError,
                     InvalidTransactionError)
from .proof_of_work import MiningResult, mine, validate_difficulty
from .transaction import Transaction
from .utils import ZERO_HASH, canonical_json, current_timestamp

CHAIN_FORMAT = "armo-edu-chain/v2"           # v2 : transactions à noms explicites, chain_id, enforce_chain_id
CHAIN_FORMAT_V1 = "armo-edu-chain/v1"        # ancien format, toujours lisible
_KEYS_V1 = {"format", "difficulty", "max_transactions_per_block", "blocks"}
_KEYS_V2 = _KEYS_V1 | {"chain_id", "enforce_chain_id"}


class ChainState:
    """
    État dérivé de la chaîne : soldes, nonces de comptes et identifiants de transactions confirmées, plus
    l'identifiant de la chaîne (hash du Genesis) et la règle « chain_id obligatoire » (anti-rejeu inter-chaînes).
    """

    def __init__(self, balances=None, nonces=None, tx_ids=None, chain_id=None, enforce_chain_id=False):
        self.balances = dict(balances or {})
        self.nonces = dict(nonces or {})
        self.tx_ids = set(tx_ids or ())
        self.chain_id = chain_id
        self.enforce_chain_id = enforce_chain_id

    def copy(self):
        return ChainState(self.balances, self.nonces, self.tx_ids, self.chain_id, self.enforce_chain_id)


def apply_transaction(tx, state):
    """
    Valide ``tx`` par rapport à ``state`` ET l'applique à ``state`` (modifié sur place : l'appelant
    travaille sur une copie). Lève InvalidTransactionError au premier défaut, sans modification partielle
    de l'état (toutes les vérifications précèdent les écritures).
    """
    tx.validate_format()                                   # format de tous les champs
    if not tx.verify_signature():                          # authenticité d'abord : on ne lit pas l'état
        raise InvalidTransactionError("signature invalide")  # d'une transaction dont l'origine est fausse
    if tx.chain_id is not None and state.chain_id is not None and tx.chain_id != state.chain_id:
        raise InvalidTransactionError("identifiant de chaîne différent : transaction signée pour une autre chaîne")
    if state.enforce_chain_id and tx.chain_id is None:
        raise InvalidTransactionError("identifiant de chaîne absent : cette chaîne exige un chain_id signé")
    tx_id = tx.tx_id
    if tx_id in state.tx_ids:
        raise InvalidTransactionError("transaction dupliquée (déjà confirmée)")
    sender = tx.sender_address
    expected = state.nonces.get(sender, 0)
    if tx.nonce < expected:
        raise InvalidTransactionError(
            f"nonce {tx.nonce} déjà consommé, attendu {expected} (rejeu ou double dépense)")
    if tx.nonce > expected:
        raise InvalidTransactionError(f"nonce {tx.nonce} trop grand, attendu {expected} (trou dans la séquence)")
    balance = state.balances.get(sender, 0)
    if tx.amount > balance:
        raise InvalidTransactionError(f"solde insuffisant ({balance} disponible, {tx.amount} demandé)")
    state.balances[sender] = balance - tx.amount
    state.balances[tx.recipient] = state.balances.get(tx.recipient, 0) + tx.amount
    state.nonces[sender] = expected + 1
    state.tx_ids.add(tx_id)


class Blockchain:
    """Chaîne de blocs pédagogique acceptant des transactions ECDSA et EdDSA."""

    def __init__(self, allocations, difficulty=2, genesis_timestamp=None, max_transactions_per_block=100,
                 enforce_chain_id=False):
        validate_difficulty(difficulty)
        if difficulty < 1:
            raise BlockchainError("La difficulté d'une chaîne doit être >= 1 (0 est réservée au Genesis)")
        if not isinstance(max_transactions_per_block, int) or isinstance(max_transactions_per_block, bool) \
                or max_transactions_per_block < 1:
            raise BlockchainError("max_transactions_per_block doit être un entier >= 1")
        if not isinstance(enforce_chain_id, bool):
            raise BlockchainError("enforce_chain_id doit être un booléen")
        self.difficulty = difficulty
        self.max_transactions_per_block = max_transactions_per_block
        self.enforce_chain_id = enforce_chain_id
        genesis = Block.genesis(allocations, genesis_timestamp)
        self.chain = [genesis]
        self.genesis_hash = genesis.hash        # ancre de confiance (en vrai : codée en dur dans le logiciel)
        self.mempool = []
        self.last_dropped = []                  # [(transaction, motif)] retirées de la mempool lors de la dernière purge
        self._state = ChainState(genesis.allocations, chain_id=genesis.hash, enforce_chain_id=enforce_chain_id)

    # --- Consultation ----------------------------------------------------------------------

    @property
    def last_block(self):
        return self.chain[-1]

    @property
    def chain_id(self):
        """Identifiant de la chaîne = hash de son Genesis (unique : dépend des allocations et de la date)."""
        return self.genesis_hash

    def get_balance(self, address):
        """Solde d'une adresse, dérivé de la chaîne (0 pour un compte inconnu)."""
        return self._state.balances.get(address, 0)

    def get_nonce(self, address):
        """Nonce que devra porter la PROCHAINE transaction confirmée de ce compte (0 au départ)."""
        return self._state.nonces.get(address, 0)

    def get_balances(self):
        """Copie de tous les soldes."""
        return dict(self._state.balances)

    def total_supply(self):
        """Somme des soldes : constante (allocations du Genesis), car il n'y a ni récompense ni frais."""
        return sum(self._state.balances.values())

    # --- Mempool -----------------------------------------------------------------------------

    def _pending_state(self):
        """État obtenu en appliquant au dernier état confirmé les transactions déjà dans la mempool."""
        state = self._state.copy()
        for tx in self.mempool:
            try:
                apply_transaction(tx, state)
            except InvalidTransactionError:
                continue          # devenue invalide : elle sera retirée au prochain minage
        return state

    def add_transaction(self, tx):
        """
        Ajoute une transaction à la mempool après validation complète (format, signature, doublon,
        nonce, solde) par rapport à l'état confirmé PLUS les transactions déjà en attente : on ne
        peut donc pas, par exemple, dépenser deux fois le même solde. Retourne le TX_ID.
        """
        if not isinstance(tx, Transaction):
            raise InvalidTransactionError("Un objet Transaction est attendu")
        state = self._pending_state()
        apply_transaction(tx, state)          # lève InvalidTransactionError si refusée ; mempool intacte
        self.mempool.append(tx)
        return tx.tx_id

    # --- Validation d'un bloc ----------------------------------------------------------------

    def _validate_block(self, block, previous, state):
        """
        Valide ``block`` par rapport à ``previous`` et à l'état ``state`` ; retourne le NOUVEL état
        (copie). ``state`` n'est jamais modifié : c'est ce qui garantit l'atomicité.
        """
        if not isinstance(block, Block):
            raise InvalidBlockError("Un objet Block est attendu")
        block.check_structure()
        if block.index != previous.index + 1:                                           # 1
            raise InvalidBlockError(f"Index incohérent : {block.index} après {previous.index}")
        if block.previous_hash != previous.hash:                                        # 2
            raise InvalidBlockError(f"Bloc {block.index} : previous_hash ne correspond pas au bloc précédent")
        block.check_hash()                                                              # 3
        if block.difficulty != self.difficulty:                                         # 4 (difficulté imposée par la chaîne)
            raise InvalidBlockError(
                f"Bloc {block.index} : difficulté {block.difficulty} différente de celle de la chaîne ({self.difficulty})")
        block.check_proof_of_work()                                                     # 4
        block.check_merkle_root()                                                       # 5
        if block.allocations:
            raise InvalidBlockError(f"Bloc {block.index} : seules les allocations du Genesis sont autorisées")
        if block.timestamp < previous.timestamp:
            raise InvalidBlockError(f"Bloc {block.index} : horodatage antérieur à celui du bloc précédent")
        if len(block.transactions) > self.max_transactions_per_block:
            raise InvalidBlockError(f"Bloc {block.index} : trop de transactions")
        new_state = state.copy()
        for position, tx in enumerate(block.transactions):                              # 6 à 11
            try:
                apply_transaction(tx, new_state)
            except InvalidTransactionError as exc:
                raise InvalidBlockError(f"Bloc {block.index}, transaction {position} : {exc}") from exc
        return new_state

    def add_block(self, block):
        """
        Valide un bloc (déjà miné) et l'ajoute à la chaîne. Atomique : si le bloc est invalide, une
        InvalidBlockError est levée et ni la chaîne, ni les soldes, ni la mempool ne changent.
        """
        self.last_dropped = []
        return self._append_block(block)

    def _append_block(self, block):
        """Valide puis ajoute le bloc, puis purge la mempool (le journal ``last_dropped`` s'accumule)."""
        new_state = self._validate_block(block, self.last_block, self._state)
        self.chain.append(block)
        self._state = new_state
        self.prune_mempool()                  # retire les transactions confirmées OU devenues invalides
        return block

    def prune_mempool(self):
        """
        Revalide la mempool, dans l'ordre, contre l'état confirmé : les transactions confirmées ou devenues
        invalides (nonce consommé, solde insuffisant parce qu'une transaction dont elles dépendaient a disparu...)
        sont retirées, et les suivantes qui dépendaient d'elles aussi. Retourne la liste des transactions
        retirées pour une raison autre que leur confirmation ; ``last_dropped`` en garde le motif.
        """
        state = self._state.copy()
        kept = []
        for tx in self.mempool:
            try:
                confirmed = tx.tx_id in self._state.tx_ids     # confirmée : retirée sans être une « erreur »
            except InvalidTransactionError:
                confirmed = False
            if confirmed:
                continue
            trial = state.copy()
            try:
                apply_transaction(tx, trial)
            except InvalidTransactionError as exc:
                self.last_dropped.append((tx, str(exc)))
                continue
            state = trial
            kept.append(tx)
        self.mempool = kept
        return [tx for tx, _ in self.last_dropped]

    # --- Création et minage d'un bloc ----------------------------------------------------------

    def build_block(self, timestamp=None):
        """
        Assemble (sans le miner) un bloc avec les transactions de la mempool qui restent valides, dans
        l'ordre. Les transactions devenues invalides sont retirées de la mempool.
        """
        state = self._state.copy()
        selected, rejected = [], []
        self.last_dropped = []
        for tx in self.mempool:
            if len(selected) >= self.max_transactions_per_block:
                break
            trial = state.copy()
            try:
                apply_transaction(tx, trial)
            except InvalidTransactionError as exc:
                rejected.append(tx)
                self.last_dropped.append((tx, str(exc)))
                continue
            state = trial
            selected.append(tx)
        if rejected:                                   # transactions devenues invalides : retirées
            self.mempool = [t for t in self.mempool if not any(t is r for r in rejected)]
        if not selected:
            raise BlockchainError("Aucune transaction valide à inclure : la mempool est vide")
        previous = self.last_block
        ts = current_timestamp() if timestamp is None else timestamp
        ts = max(ts, previous.timestamp)               # l'horodatage ne recule jamais
        return Block(previous.index + 1, ts, selected, previous.hash, self.difficulty)

    def mine_pending_transactions(self, timestamp=None, max_attempts=None):
        """
        Construit un bloc à partir de la mempool, le mine (Proof of Work), le valide et l'ajoute à la
        chaîne. Retourne (bloc, MiningResult) : le résultat donne le nonce, le nombre de tentatives et le temps.
        """
        block = self.build_block(timestamp)               # réinitialise last_dropped et y note les retraits
        result = mine(block, max_attempts)
        self._append_block(block)                          # idem, sans effacer les retraits déjà notés
        return block, result

    # --- Validation de toute la chaîne ---------------------------------------------------------

    def validate_chain(self, chain=None, expected_genesis_hash=None):
        """
        Revalide TOUTE la chaîne depuis le Genesis, sans rien supposer de l'état en cache : les soldes
        et nonces sont recalculés à partir des allocations et des transactions. Lève InvalidChainError
        au premier défaut ; sinon retourne l'état recalculé (ChainState).
        """
        chain = self.chain if chain is None else chain
        trusted = self.genesis_hash if expected_genesis_hash is None else expected_genesis_hash
        if not isinstance(chain, list) or not chain:
            raise InvalidChainError("Chaîne vide ou mal formée")
        genesis = chain[0]
        try:
            self._validate_genesis(genesis, trusted)
            state = ChainState(genesis.allocations, chain_id=genesis.hash, enforce_chain_id=self.enforce_chain_id)
            for i in range(1, len(chain)):
                state = self._validate_block(chain[i], chain[i - 1], state)
        except InvalidBlockError as exc:
            raise InvalidChainError(str(exc)) from exc
        return state

    def _validate_genesis(self, genesis, trusted_hash):
        if not isinstance(genesis, Block):
            raise InvalidBlockError("Genesis invalide")
        genesis.check_structure()
        if genesis.index != 0 or genesis.previous_hash != ZERO_HASH or genesis.transactions \
                or genesis.difficulty != 0:
            raise InvalidBlockError("Genesis invalide : index 0, previous_hash nul, sans transaction, difficulté 0")
        genesis.check_hash()
        genesis.check_merkle_root()
        if genesis.hash != trusted_hash:
            raise InvalidBlockError("Genesis différent du Genesis de confiance de la chaîne")

    def is_valid(self):
        """Vrai si toute la chaîne est valide ET si l'état en cache est identique à l'état recalculé."""
        try:
            state = self.validate_chain()
        except InvalidChainError:
            return False
        return (state.balances == self._state.balances and state.nonces == self._state.nonces
                and state.tx_ids == self._state.tx_ids)

    def validation_error(self):
        """Message décrivant le premier défaut de la chaîne, ou None si elle est valide."""
        try:
            self.validate_chain()
        except InvalidChainError as exc:
            return str(exc)
        return None if self.is_valid() else "état en cache incohérent avec la chaîne"

    # --- Sauvegarde / chargement -------------------------------------------------------------------

    def to_dict(self):
        """Chaîne sérialisable en JSON. Ne contient AUCUNE clé privée ; la mempool n'est pas sauvegardée."""
        return {"format": CHAIN_FORMAT, "difficulty": self.difficulty,
                "max_transactions_per_block": self.max_transactions_per_block,
                "chain_id": self.genesis_hash, "enforce_chain_id": self.enforce_chain_id,
                "blocks": [b.to_dict() for b in self.chain]}

    @classmethod
    def from_dict(cls, data, expected_genesis_hash=None):
        """
        Reconstruit une chaîne et la REVALIDE entièrement (rien du fichier n'est cru sur parole).
        Si ``expected_genesis_hash`` est donné, le Genesis chargé doit lui correspondre.
        """
        valid_shape = isinstance(data, dict) and (
            (data.get("format") == CHAIN_FORMAT and set(data) == _KEYS_V2)
            or (data.get("format") == CHAIN_FORMAT_V1 and set(data) == _KEYS_V1))
        if not valid_shape:
            raise InvalidChainError("Fichier de chaîne mal formé ou format non supporté")
        enforce = data.get("enforce_chain_id", False)
        if not isinstance(enforce, bool):
            raise InvalidChainError("enforce_chain_id doit être un booléen")
        if not isinstance(data["blocks"], list) or not data["blocks"]:
            raise InvalidChainError("Fichier de chaîne : liste de blocs absente")
        try:
            blocks = [Block.from_dict(b) for b in data["blocks"]]
            chain = cls.__new__(cls)
            validate_difficulty(data["difficulty"])
            maximum = data["max_transactions_per_block"]
            if not isinstance(maximum, int) or isinstance(maximum, bool) or maximum < 1:
                raise InvalidChainError("max_transactions_per_block invalide")
            chain.difficulty = data["difficulty"]
            chain.max_transactions_per_block = maximum
            chain.enforce_chain_id = enforce
            chain.chain = blocks
            chain.genesis_hash = blocks[0].hash if expected_genesis_hash is None else expected_genesis_hash
            chain.mempool = []
            chain.last_dropped = []
            if "chain_id" in data and data["chain_id"] != blocks[0].hash:
                raise InvalidChainError("chain_id incohérent avec le hash du Genesis")
            chain._state = chain.validate_chain()
        except InvalidChainError:
            raise
        except BlockchainError as exc:
            raise InvalidChainError(f"Chaîne invalide : {exc}") from exc
        return chain

    def save(self, path):
        """Écrit la chaîne dans un fichier JSON (UTF-8)."""
        with open(path, "w", encoding="utf-8") as f:
            f.write(canonical_json(self.to_dict()).decode("ascii"))

    @classmethod
    def load(cls, path, expected_genesis_hash=None):
        """Lit un fichier JSON puis revalide toute la chaîne."""
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as exc:
            raise InvalidChainError(f"Fichier illisible : {exc}") from exc
        return cls.from_dict(data, expected_genesis_hash)
