import pytest

from sentinel.analyzers.apex.parser import parse_apex


@pytest.mark.parametrize(
    "decl,expected",
    [
        ("public with sharing class A {}", "with"),
        ("public without sharing class A {}", "without"),
        ("public inherited sharing class A {}", "inherited"),
        ("global WITHOUT   SHARING class A {}", "without"),
        ("public class A {}", None),
    ],
)
def test_sharing_keyword_detection(decl, expected):
    assert parse_apex(decl)[0].sharing == expected
