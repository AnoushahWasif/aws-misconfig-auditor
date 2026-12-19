"""Random patterns and values checked against fnmatch, which has the same * and ? rules.

fnmatch builds a regex, so it is fine as a reference on short input but not for real policies.
The alphabet leaves out [ because fnmatch treats it as a character class.
"""

from fnmatch import fnmatchcase

from hypothesis import given
from hypothesis import strategies as st

from auditor.patterns import Match, action_matches, resource_matches

patterns = st.text(alphabet="ab:*?", max_size=12)
values = st.text(alphabet="abAB:*?", max_size=12)
plain = st.text(alphabet="abAB:/", max_size=12)


@given(patterns, values)
def test_resources_agree_with_fnmatch(pattern: str, value: str) -> None:
    expected = Match.YES if fnmatchcase(value, pattern) else Match.NO
    assert resource_matches(pattern, value, variables=True) is expected


@given(patterns, values)
def test_actions_agree_with_fnmatch_ignoring_case(pattern: str, value: str) -> None:
    assert action_matches(pattern, value) is fnmatchcase(value.casefold(), pattern.casefold())


@given(plain, plain)
def test_pattern_without_wildcards_matches_only_itself(pattern: str, value: str) -> None:
    assert (resource_matches(pattern, value, variables=True) is Match.YES) is (pattern == value)


@given(values)
def test_star_matches_everything(value: str) -> None:
    assert action_matches("*", value)
    assert resource_matches("*", value, variables=True) is Match.YES


@given(plain, plain, values)
def test_variable_is_uncertain_exactly_where_a_star_would_match(
    before: str, after: str, value: str
) -> None:
    with_variable = before + "${aws:username}" + after
    with_star = before + "*" + after
    result = resource_matches(with_variable, value, variables=True)
    if fnmatchcase(value, with_star):
        assert result is Match.UNCERTAIN
    else:
        assert result is Match.NO
