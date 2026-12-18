"""
IAM condition evaluation with three answers: True, False, or None for unknown.

Most condition keys describe the request (source address, MFA, tags) and cannot be
known from the policies alone. Such a condition is unknown. It is neither treated as
met nor as a reason to drop the statement.
"""

import re
from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Any, Optional

Context = Mapping[str, str]  # lower-case key -> value

_VARIABLE = re.compile(r"\$\{([^}]*)\}")
_LITERALS = {"*": "*", "?": "?", "$": "$"}


def as_list(value: Any) -> list[Any]:
    """Policy fields hold one value or a list."""
    return value if isinstance(value, list) else [] if value is None else [value]


@lru_cache(maxsize=65536)
def glob(pattern: str) -> re.Pattern[str]:
    """Compile an IAM pattern. fnmatch is not used: it gives [ ] a meaning that IAM does not."""
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(escaped + r"\Z", re.DOTALL)


def all3(answers: list[Optional[bool]]) -> Optional[bool]:
    """Logical AND: one False decides, then one unknown."""
    if False in answers:
        return False
    return None if None in answers else True


def any3(answers: list[Optional[bool]]) -> Optional[bool]:
    """Logical OR: one True decides, then one unknown."""
    if True in answers:
        return True
    return None if None in answers else False


def match_text(
    pattern: str, value: str, context: Context, wildcards: bool = True
) -> Optional[bool]:
    """
    Match a value with a pattern that may hold policy variables such as ${aws:username}.

    A variable without a known value could be anything, so a match that depends on it
    is unknown.
    """
    if "${" not in pattern:
        return bool(glob(pattern).match(value)) if wildcards else pattern == value
    unknown = False
    regex, position = "", 0
    for variable in _VARIABLE.finditer(pattern):
        regex += _escape(pattern[position : variable.start()], wildcards)
        name = variable.group(1)
        known = _LITERALS.get(name, context.get(name.strip().lower()))
        if known is None:
            unknown = True
            regex += ".*"
        else:
            regex += re.escape(known)
        position = variable.end()
    regex += _escape(pattern[position:], wildcards)
    if not re.fullmatch(regex, value, re.DOTALL):
        return False
    return None if unknown else True


def _escape(text: str, wildcards: bool) -> str:
    escaped = re.escape(text)
    return escaped.replace(r"\*", ".*").replace(r"\?", ".") if wildcards else escaped


_Compare = Callable[[str, str, Context], Optional[bool]]


def _equals(pattern: str, value: str, context: Context) -> Optional[bool]:
    return match_text(pattern, value, context, wildcards=False)


def _ignore_case(pattern: str, value: str, context: Context) -> Optional[bool]:
    # Variable names are looked up in lower case, so lowering the pattern is safe.
    return match_text(pattern.lower(), value.lower(), context, wildcards=False)


# Operator -> (comparison, negated). ArnEquals and ArnLike behave the same.
_OPERATORS: dict[str, tuple[_Compare, bool]] = {
    "stringequals": (_equals, False),
    "stringnotequals": (_equals, True),
    "stringequalsignorecase": (_ignore_case, False),
    "stringnotequalsignorecase": (_ignore_case, True),
    "stringlike": (match_text, False),
    "stringnotlike": (match_text, True),
    "arnequals": (match_text, False),
    "arnlike": (match_text, False),
    "arnnotequals": (match_text, True),
    "arnnotlike": (match_text, True),
    "bool": (_ignore_case, False),
}


def evaluate(condition: Any, context: Context) -> Optional[bool]:
    """Evaluate a Condition block. No condition is True."""
    if not condition:
        return True
    if not isinstance(condition, dict):
        return None
    answers: list[Optional[bool]] = []
    for operator, block in condition.items():
        if not isinstance(block, dict):
            return None
        for key, expected in block.items():
            answers.append(_evaluate_one(str(operator), str(key), as_list(expected), context))
    return all3(answers)


def _evaluate_one(operator: str, key: str, expected: list[Any], context: Context) -> Optional[bool]:
    value = context.get(key.lower())
    # Every key in the context has exactly one value, so the set operators change nothing.
    name = operator.lower().removeprefix("foranyvalue:").removeprefix("forallvalues:")
    name = name.removesuffix("ifexists")
    if value is None:
        return None
    if name == "null":  # "true" asks for a request without the key
        return [str(e).lower() for e in expected] == ["false"]
    if name not in _OPERATORS:
        return None
    compare, negated = _OPERATORS[name]
    answer = any3([compare(str(e), value, context) for e in expected])
    return None if answer is None else answer != negated


def unknown_keys(condition: Any, context: Context) -> set[str]:
    """Condition keys and operators that could not be evaluated, for the report."""
    if not isinstance(condition, dict):
        return set()
    result = set()
    for operator, block in condition.items():
        for key, expected in block.items() if isinstance(block, dict) else ():
            if _evaluate_one(str(operator), str(key), as_list(expected), context) is None:
                result.add(str(key))
    return result
