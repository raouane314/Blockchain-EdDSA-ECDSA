"""
Partie C : blockchain pédagogique avec transactions signées ECDSA et EdDSA.

Ce package n'implémente AUCUN algorithme cryptographique : il réutilise ``crypto_layer`` (parties A et B)
via ``blockchain.signatures``. Il contient les transactions, les blocs, l'arbre de Merkle, la Proof of Work
et la validation complète de la chaîne.
"""

from .block import Block
from .blockchain import Blockchain, ChainState
from .errors import (BlockchainError, InvalidBlockError, InvalidChainError,
                     InvalidTransactionError, MiningError, SignatureFormatError)
from .merkle_tree import MerkleTree, merkle_proof, merkle_root, verify_merkle_proof
from .proof_of_work import MiningResult, mine, verify_proof_of_work
from .signatures import address_from_public_key
from .transaction import Transaction
from .wallet import Wallet

__all__ = ["Block", "Blockchain", "ChainState", "Transaction", "Wallet", "MerkleTree",
           "merkle_root", "merkle_proof", "verify_merkle_proof", "mine", "MiningResult",
           "verify_proof_of_work", "address_from_public_key", "BlockchainError",
           "InvalidBlockError", "InvalidChainError", "InvalidTransactionError", "MiningError",
           "SignatureFormatError"]
