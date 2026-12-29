"""Matching IAM action and resource patterns.

Patterns come from the export, so anyone who can write a policy in the account chooses them.
They are matched with a two-pointer glob instead of a regex: a regex built from a pattern like
``a*a*a*...b`` can backtrack for minutes, while this is at worst pattern length times value
length.
"""

from enum import Enum
from functools import lru_cache


class Match(Enum):
    NO = "no"
    YES = "yes"
    # The pattern has a policy variable such as ${aws:username}. Its value depends on the
    # request, which the export doesn't have, so the pattern might or might not match.
    UNCERTAIN = "uncertain"


class _Wild(Enum):
    ANY = "*"
    ONE = "?"


type _Token = str | _Wild

# ${*}, ${?} and ${$} are how a 2012-10-17 policy writes those characters literally.
_ESCAPES = {"*", "?", "$"}


def action_matches(pattern: str, action: str) -> bool:
    """IAM compares actions case-insensitively, and actions can't hold policy variables."""
    tokens, _ = _tokenize(pattern.casefold(), variables=False)
    return _glob(tokens, action.casefold())


def resource_matches(pattern: str, resource: str, *, variables: bool) -> Match:
    """Resources compare case-sensitively. ``variables`` is True only for 2012-10-17 policies:
    in older versions ``${`` is plain text."""
    tokens, has_variable = _tokenize(pattern, variables=variables)
    if not _glob(tokens, resource):
        return Match.NO
    return Match.UNCERTAIN if has_variable else Match.YES


# Every user and role is asked about the same few patterns, once per role when following chains.
@lru_cache(maxsize=4096)
def _tokenize(pattern: str, *, variables: bool) -> tuple[tuple[_Token, ...], bool]:
    tokens: list[_Token] = []
    has_variable = False
    i = 0
    while i < len(pattern):
        if variables and pattern.startswith("${", i):
            end = pattern.find("}", i + 2)
            if end != -1:
                name = pattern[i + 2 : end]
                if name in _ESCAPES:
                    tokens.append(name)
                else:
                    # Any value is possible, so match it like * and remember the match is a guess.
                    _append_any(tokens)
                    has_variable = True
                i = end + 1
                continue
        char = pattern[i]
        if char == "*":
            _append_any(tokens)
        elif char == "?":
            tokens.append(_Wild.ONE)
        else:
            tokens.append(char)
        i += 1
    return tuple(tokens), has_variable


def _append_any(tokens: list[_Token]) -> None:
    if not tokens or tokens[-1] is not _Wild.ANY:
        tokens.append(_Wild.ANY)


def _glob(tokens: tuple[_Token, ...], value: str) -> bool:
    t = v = 0
    # Where the last * was and how much of the value it has taken so far. On a mismatch the *
    # takes one more character and matching restarts after it. Earlier stars never need to
    # take more, which is what keeps this from backtracking.
    star = -1
    star_v = 0
    while v < len(value):
        if t < len(tokens) and (tokens[t] is _Wild.ONE or tokens[t] == value[v]):
            t += 1
            v += 1
        elif t < len(tokens) and tokens[t] is _Wild.ANY:
            star = t
            star_v = v
            t += 1
        elif star != -1:
            star_v += 1
            v = star_v
            t = star + 1
        else:
            return False
    while t < len(tokens) and tokens[t] is _Wild.ANY:
        t += 1
    return t == len(tokens)
