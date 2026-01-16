import os

import pytest

from data_collection import validate_url, is_domain_allowed


def test_validate_url_basic() -> None:
    assert validate_url("https://example.com") is True
    assert validate_url("http://example.com") is True
    assert validate_url("ftp://example.com") is False
    assert validate_url("not-a-url") is False


@pytest.mark.parametrize(
    "allowed, url, expected",
    [
        ("example.com", "https://example.com", True),
        ("example.com", "https://sub.example.com", True),
        ("example.com", "https://other.com", False),
    ],
)
def test_is_domain_allowed(monkeypatch: pytest.MonkeyPatch, allowed: str, url: str, expected: bool) -> None:
    monkeypatch.setenv("SECURE_SCRAPER_ALLOWED_DOMAINS", allowed)
    assert is_domain_allowed(url) is expected
