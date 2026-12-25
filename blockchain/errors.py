"""
Exceptions de la couche blockchain.

Toutes héritent de ``BlockchainError`` (elle-même une ``ValueError``) : un seul ``except``
permet d'attraper toute erreur métier, tandis que les sous-classes précisent la cause.
"""


class BlockchainError(ValueError):
    """Erreur générique de la couche blockchain."""


class SignatureFormatError(BlockchainError):
    """Type de signature inconnu, ou clé publique / signature mal encodée."""


class InvalidTransactionError(BlockchainError):
    """Transaction mal formée, mal signée ou incompatible avec l'état des comptes."""


class InvalidBlockError(BlockchainError):
    """Bloc mal formé ou ne respectant pas une règle de validation."""


class InvalidChainError(BlockchainError):
    """Chaîne invalide (un des blocs ne respecte pas les règles)."""


class MiningError(BlockchainError):
    """Échec du minage (difficulté invalide, nombre maximal de tentatives atteint, ...)."""
