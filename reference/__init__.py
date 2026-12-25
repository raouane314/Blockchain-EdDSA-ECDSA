"""Implémentations de référence basées sur la bibliothèque `cryptography`."""

from . import ecdsa_reference, eddsa_reference  # noqa: F401

__all__ = ["ecdsa_reference", "eddsa_reference"]
