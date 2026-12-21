"""Custom exceptions for cryptovincibility."""


class CryptovincibilityError(Exception):
    """Base exception for all cryptovincibility errors."""


class EnvelopeError(CryptovincibilityError):
    """Raised when an encrypted envelope is malformed or cannot be parsed."""


class UnknownAlgorithmError(CryptovincibilityError):
    """Raised when an algorithm ID is not registered."""


class KeyNotFoundError(CryptovincibilityError):
    """Raised when a referenced key ID (kid) is missing from the keyring."""


class CryptoPolicyError(CryptovincibilityError):
    """Raised when a policy configuration is invalid or violated."""


class RevokedAlgorithmError(CryptoPolicyError):
    """Raised when attempting to decrypt or encrypt with a revoked algorithm."""
