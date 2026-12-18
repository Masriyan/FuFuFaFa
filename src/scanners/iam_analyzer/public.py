"""
What a resource or trust policy gives to somebody outside of the account.

All scanners use this module, so that one policy cannot be public in one result and
private in another.
"""

from collections.abc import Callable, Iterable
from typing import Any, Optional

from src.scanners.iam_analyzer.conditions import as_list, evaluate
from src.scanners.iam_analyzer.graph import Statement, covers_action

ASSUME_ROLE = ("sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML")
USE_FUNCTION = ("lambda:InvokeFunction", "lambda:InvokeFunctionUrl", "lambda:GetFunction")

# An attacker with an AWS account of their own. The ARN is left out on purpose: with a
# pattern such as arn:aws:iam::*:role/deploy, an attacker can choose a name that fits.
OUTSIDER = {
    "aws:principalaccount": "000000000000",
    "aws:principalorgid": "o-0000000000",
    "aws:principalorgpaths": "o-0000000000/r-0000/ou-0000-00000000/",
    "aws:principalisawsservice": "false",
    "aws:viaawsservice": "false",
    "aws:securetransport": "true",
}


def is_public_principal(principal: Any) -> bool:
    """True for Principal "*" in any of its spellings."""
    return principal == "*" or (
        isinstance(principal, dict) and "*" in as_list(principal.get("AWS"))
    )


def names_everyone(statement: Statement) -> bool:
    """Does the statement apply to identities that it does not name?"""
    return "NotPrincipal" in statement or is_public_principal(statement.get("Principal"))


def access(
    statements: Iterable[Statement],
    actions: Iterable[str],
    context: dict[str, str],
    concerns: Callable[[Statement], bool] = names_everyone,
) -> Optional[str]:
    """
    Can an identity with this context use one of the actions?

    Returns "yes", "conditional" when it depends on something unknown, or None.
    ``concerns`` tells whether a statement applies to the identity.
    """
    relevant = [s for s in statements if concerns(s)]
    best = None
    for action in actions:
        answer, doubt = None, False
        for statement in relevant:
            if not covers_action(statement, action):
                continue
            applies = evaluate(statement.get("Condition"), context)
            if applies is False:
                continue
            if statement.get("Effect") == "Deny":
                if applies:
                    answer = None
                    break
                doubt = True
            elif statement.get("Effect") == "Allow" and answer != "yes":
                answer = "yes" if applies else "conditional"
        if answer == "yes" and not doubt:
            return "yes"
        best = best or (answer and "conditional")
    return best


def function_access(statements: Iterable[Statement]) -> tuple[Optional[str], bool]:
    """
    Can everybody use a Lambda function? The second value: only through a function URL.

    With the type AWS_IAM the caller needs an AWS account, which everybody can have.
    """
    statements = list(statements)
    direct = access(statements, USE_FUNCTION, {**OUTSIDER, "lambda:invokedviafunctionurl": "false"})
    if direct == "yes":
        return direct, False
    answers = [
        access(
            statements,
            USE_FUNCTION,
            {
                **OUTSIDER,
                "lambda:functionurlauthtype": kind,
                "lambda:invokedviafunctionurl": "true",
            },
        )
        for kind in ("NONE", "AWS_IAM")
    ]
    return ("yes", True) if "yes" in answers else (direct or answers[0] or answers[1], False)
