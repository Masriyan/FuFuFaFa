"""
Shannon entropy calculation for secret detection.

High-entropy strings are likely to be secrets, API keys, or other sensitive data.
"""

import math
import re
import string
from typing import Any


def calculate_entropy(data: str) -> float:
    """
    Calculate Shannon entropy of a string.

    Higher entropy indicates more randomness, which is characteristic of
    secrets, API keys, and other sensitive credentials.

    Args:
        data: String to calculate entropy for

    Returns:
        Shannon entropy value (0.0 to ~4.7 for typical text)
    """
    if not data:
        return 0.0

    # Count character frequencies
    freq: dict[str, int] = {}
    for char in data:
        freq[char] = freq.get(char, 0) + 1

    # Calculate entropy
    length = len(data)
    entropy = 0.0

    for count in freq.values():
        if count > 0:
            probability = count / length
            entropy -= probability * math.log2(probability)

    return entropy


def is_high_entropy(
    data: str,
    threshold: float = 4.5,
    min_length: int = 20,
    max_length: int = 200,
) -> bool:
    """
    Check if a string has high entropy (likely a secret).

    Args:
        data: String to check
        threshold: Entropy threshold (default 4.5)
        min_length: Minimum string length to consider
        max_length: Maximum string length to consider

    Returns:
        True if string has high entropy
    """
    # Skip strings that are too short or too long
    if len(data) < min_length or len(data) > max_length:
        return False

    # Skip strings that are clearly not secrets
    if _is_likely_not_secret(data):
        return False

    entropy = calculate_entropy(data)
    return entropy >= threshold


_HASH_PREFIX = re.compile(r"(?:sha(?:1|256|384|512)|md5)[-:=]", re.IGNORECASE)
_PUBLIC_PEM = re.compile(
    r"-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE REQUEST|X509 CRL)-----"
    r"[\s\S]{0,20000}?-----END \1-----"
)
# The key type at the start of a public SSH key. Private keys start with "b3BlbnNzaC1r".
_PUBLIC_SSH = re.compile(r"AAAA(?:B3NzaC1|C3NzaC1|E2VjZHNh|GnNrLX|InNrLW)")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")


def _is_likely_not_secret(data: str) -> bool:
    """Filter strings that look random but are identifiers, hashes or paths."""
    # Hex strings (checksums, commit IDs) and UUIDs
    if re.fullmatch(r"[0-9a-fA-F-]+", data):
        return True
    if _HASH_PREFIX.match(data) or _PUBLIC_SSH.match(data):
        return True
    # Alphabets used for encoding tables
    if "abcdefghijklm" in data.lower():
        return True
    # File paths and URLs. Base64 rarely contains this many slashes in readable parts.
    if data.count("/") > 2 and len(data) / data.count("/") < 16:
        return True
    # Random tokens of this length practically always mix all three classes.
    return not (
        any(c in string.ascii_uppercase for c in data)
        and any(c in string.ascii_lowercase for c in data)
        and any(c in string.digits for c in data)
    )


def find_high_entropy_strings(
    text: str,
    threshold: float = 4.5,
    min_length: int = 20,
    max_length: int = 200,
) -> list[dict[str, Any]]:
    """
    Find high-entropy strings in text.

    Whole tokens are judged: a 5,000 character base64 image is skipped, not cut into
    200 character pieces that would each look like a secret.

    Returns:
        List of dicts with 'value', 'entropy', 'start', 'end'
    """
    results = []
    if "-----BEGIN " in text:  # certificates and public keys are not secret
        text = _PUBLIC_PEM.sub(lambda m: " " * len(m.group()), text)
    for match in _TOKEN.finditer(text):
        value = match.group()
        if _HASH_PREFIX.match(value):  # "sha256=..." as in the RECORD file of Python packages
            continue
        # "name=VALUE" is one token for the regex; judge the value only.
        head, sep, tail = value.partition("=")
        offset = len(head) + 1 if sep and len(tail.strip("=")) >= min_length else 0
        value = value[offset:]
        if _HASH_PREFIX.match(text[max(0, match.start() - 7) : match.start()] or " "):
            continue
        if is_high_entropy(value, threshold, min_length, max_length):
            results.append(
                {
                    "value": value,
                    "entropy": calculate_entropy(value),
                    "start": match.start() + offset,
                    "end": match.end(),
                }
            )
    return results


def calculate_confidence(
    entropy: float,
    threshold: float = 4.5,
    max_entropy: float = 6.0,
) -> float:
    """
    Calculate confidence score based on entropy.

    Args:
        entropy: Calculated entropy value
        threshold: Minimum entropy threshold
        max_entropy: Maximum expected entropy

    Returns:
        Confidence score between 0.0 and 1.0
    """
    if entropy < threshold:
        return 0.0

    # Scale confidence from 0.5 at threshold to 1.0 at max_entropy
    normalized = (entropy - threshold) / (max_entropy - threshold)
    confidence = 0.5 + (normalized * 0.5)

    return min(1.0, max(0.0, confidence))
