"""Transactions dépendantes, ordre de traitement, purge de la mempool, somme des fonds constante."""

import pytest

from blockchain import Blockchain, BlockchainError, InvalidBlockError, InvalidTransactionError, Wallet

from conftest import TS0, forge_block, snapshot


@pytest.fixture
def trio():
    """A (ECDSA) possède 20, B (EdDSA) possède 30, C (ECDSA) possède 0 ; D (EdDSA) sert de bénéficiaire annexe."""
    a, b, c, d = Wallet("ECDSA"), Wallet("EdDSA"), Wallet("ECDSA"), Wallet("EdDSA")
    chain = Blockchain({a.address: 20, b.address: 30}, difficulty=1, genesis_timestamp=TS0)
    return chain, a, b, c, d


def parent_child(a, b, c):
    """Exemple du cahier des charges : A (20) reçoit 30 de B puis envoie 30 à C."""
    parent = b.create_transaction(a.address, 30, 0, timestamp=TS0 + 1)
    child = a.create_transaction(c.address, 30, 0, timestamp=TS0 + 2)
    return parent, child


def balances(chain, *wallets):
    return [chain.get_balance(w.address) for w in wallets]


def test_dependent_transaction_needs_its_parent_first(trio):
    chain, a, b, c, _ = trio
    parent, child = parent_child(a, b, c)
    with pytest.raises(InvalidTransactionError, match="solde insuffisant"):
        chain.add_transaction(child)                       # enfant d'abord : A n'a que 20
    chain.add_transaction(parent)
    chain.add_transaction(child)                           # parent en attente : A disposera de 50
    assert chain.mempool == [parent, child] and balances(chain, a, b, c) == [20, 30, 0]   # rien de confirmé


def test_dependent_chain_is_mined_in_order_and_funds_are_conserved(trio):
    chain, a, b, c, _ = trio
    parent, child = parent_child(a, b, c)
    chain.add_transaction(parent)
    chain.add_transaction(child)
    block, _ = chain.mine_pending_transactions(timestamp=TS0 + 10)
    assert block.transactions == [parent, child]
    assert balances(chain, a, b, c) == [20, 0, 30] and chain.total_supply() == 50
    assert [chain.get_nonce(w.address) for w in (a, b, c)] == [1, 1, 0] and chain.is_valid()


def test_block_with_child_before_parent_or_without_parent_is_rejected(trio):
    chain, a, b, c, _ = trio
    parent, child = parent_child(a, b, c)
    before = snapshot(chain)
    for txs in ([child], [child, parent]):
        with pytest.raises(InvalidBlockError, match="solde insuffisant"):
            chain.add_block(forge_block(chain, txs))
        assert snapshot(chain) == before
    chain.add_block(forge_block(chain, [parent, child]))   # bon ordre
    assert balances(chain, a, b, c) == [20, 0, 30]


def test_invalid_parent_drags_its_dependent_out_of_the_mempool(trio):
    chain, a, b, c, _ = trio
    parent, child = parent_child(a, b, c)
    chain.add_transaction(parent)
    chain.add_transaction(child)
    parent.amount = 31                                      # le parent devient invalide (signature)
    with pytest.raises(BlockchainError, match="Aucune transaction valide"):
        chain.mine_pending_transactions(timestamp=TS0 + 10)
    assert chain.mempool == [] and len(chain.chain) == 1     # tout est retiré, rien n'est confirmé
    reasons = [reason for _, reason in chain.last_dropped]
    assert len(reasons) == 2 and "signature invalide" in reasons[0] and "solde insuffisant" in reasons[1]
    assert balances(chain, a, b, c) == [20, 30, 0] and chain.total_supply() == 50 and chain.is_valid()


def test_valid_transactions_survive_when_an_unrelated_one_is_dropped(trio):
    chain, a, b, c, d = trio
    parent, child = parent_child(a, b, c)
    other = a.create_transaction(d.address, 5, 1, timestamp=TS0 + 3)      # nonce 1 d'A, indépendante du parent
    for tx in (parent, child, other):
        chain.add_transaction(tx)
    child.amount = 29                                       # l'enfant devient invalide ; `other` (nonce 1) dépend de lui
    block, _ = chain.mine_pending_transactions(timestamp=TS0 + 10)
    assert block.transactions == [parent]                   # nonce 0 d'A cassé : le nonce 1 est un trou -> retiré aussi
    assert chain.mempool == [] and balances(chain, a, b, c, d) == [50, 0, 0, 0] and chain.total_supply() == 50


def test_competing_block_invalidates_pending_transactions_which_are_purged(trio):
    chain, a, b, c, d = trio
    parent, child = parent_child(a, b, c)
    chain.add_transaction(parent)
    chain.add_transaction(child)
    rival = b.create_transaction(d.address, 30, 0, timestamp=TS0 + 3)       # B dépense ses 30 ailleurs, même nonce 0
    chain.add_block(forge_block(chain, [rival]))
    assert chain.mempool == []                                              # parent (nonce consommé) ET enfant retirés
    assert len(chain.last_dropped) == 2 and "déjà consommé" in chain.last_dropped[0][1]
    assert balances(chain, a, b, c, d) == [20, 0, 0, 30] and chain.total_supply() == 50 and chain.is_valid()


def test_confirmed_transactions_are_removed_without_being_reported_as_dropped(trio):
    chain, a, b, c, _ = trio
    parent, child = parent_child(a, b, c)
    chain.add_transaction(parent)
    chain.add_transaction(child)
    chain.add_block(forge_block(chain, [parent]))           # seul le parent est confirmé (un autre mineur)
    assert chain.mempool == [child] and chain.last_dropped == []          # l'enfant reste valable : A a maintenant 50


def test_no_double_spend_through_pending_funds(trio):
    chain, a, b, c, d = trio
    parent, child = parent_child(a, b, c)
    chain.add_transaction(parent)
    chain.add_transaction(child)                            # A : 20 + 30 - 30 = 20 restants
    with pytest.raises(InvalidTransactionError, match="solde insuffisant"):
        chain.add_transaction(a.create_transaction(d.address, 21, 1, timestamp=TS0 + 4))   # 21 > 20
    with pytest.raises(InvalidTransactionError, match="déjà consommé|trop grand"):
        chain.add_transaction(a.create_transaction(d.address, 5, 0, timestamp=TS0 + 5))    # nonce 0 déjà en attente
    chain.add_transaction(a.create_transaction(d.address, 20, 1, timestamp=TS0 + 6))       # exactement le reste
    chain.mine_pending_transactions(timestamp=TS0 + 10)
    assert balances(chain, a, b, c, d) == [0, 0, 30, 20] and chain.total_supply() == 50


def test_block_size_limit_keeps_the_dependent_transaction_for_the_next_block():
    a, b, c = Wallet("ECDSA"), Wallet("EdDSA"), Wallet("ECDSA")
    chain = Blockchain({a.address: 20, b.address: 30}, difficulty=1, genesis_timestamp=TS0, max_transactions_per_block=1)
    parent, child = parent_child(a, b, c)
    chain.add_transaction(parent)
    chain.add_transaction(child)
    first, _ = chain.mine_pending_transactions(timestamp=TS0 + 10)
    assert first.transactions == [parent] and chain.mempool == [child]
    second, _ = chain.mine_pending_transactions(timestamp=TS0 + 20)
    assert second.transactions == [child] and balances(chain, a, b, c) == [20, 0, 30] and chain.is_valid()


def test_total_supply_is_constant_through_a_long_dependent_sequence():
    wallets = [Wallet("ECDSA" if i % 2 == 0 else "EdDSA") for i in range(4)]
    chain = Blockchain({wallets[0].address: 100}, difficulty=1, genesis_timestamp=TS0)
    nonces = [0] * 4
    for step in range(8):                                    # chaque compte reçoit puis renvoie : dépendances en cascade
        src, dst = wallets[step % 4], wallets[(step + 1) % 4]
        amount = chain.get_balance(src.address) + sum(
            t.amount for t in chain.mempool if t.recipient == src.address) - sum(
            t.amount for t in chain.mempool if t.sender == src.public_key_hex)
        chain.add_transaction(src.create_transaction(dst.address, amount, nonces[step % 4], timestamp=TS0 + step))
        nonces[step % 4] += 1
    chain.mine_pending_transactions(timestamp=TS0 + 100)
    assert chain.total_supply() == 100 and chain.is_valid() and len(chain.chain[1].transactions) == 8
