"""Secret detection scanner."""

from src.scanners.secrets.entropy import calculate_entropy, is_high_entropy
from src.scanners.secrets.patterns import SecretPattern, get_all_patterns
from src.scanners.secrets.scanner import SecretScanner

__all__ = [
    "SecretPattern",
    "SecretScanner",
    "calculate_entropy",
    "get_all_patterns",
    "is_high_entropy",
]
