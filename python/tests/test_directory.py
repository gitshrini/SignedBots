import json
import pathlib

import pytest

from signedbots import BotStatus, BotVerifier, DirectoryResponse, SignedRequest

CASES = json.loads((pathlib.Path(__file__).parents[2] / "vectors" / "generated.json").read_text())
CASE = next(case for case in CASES if case["name"] == "ed25519")
UNLISTED = next(case for case in CASES if case["name"] == "key not listed")


class Site:
    """Serves one case's key list, and counts how often it is asked."""

    def __init__(self, case=CASE, cache_control=None):
        self.response = next(iter(case["directories"].values()))
        self.cache_control = cache_control
        self.fetches = 0
        self.now = case["now"]
        self.up = True

    def fetch(self, url):
        self.fetches += 1
        if not self.up:
            return None
        headers = dict(self.response["headers"])
        if self.cache_control:
            headers["cache-control"] = self.cache_control
        return DirectoryResponse(self.response["status"], headers, self.response["body"].encode())

    def verifier(self):
        return BotVerifier(CASE["options"]["trustedAgents"], fetch=self.fetch, clock=lambda: self.now)


def check(verifier):
    r = CASE["request"]
    return verifier.verify(SignedRequest(r["method"], r["scheme"], r["authority"], r["target"], r["headers"])).status


@pytest.mark.parametrize(
    ("cache_control", "seconds", "fetches"),
    [
        (None, 299, 1),
        ("max-age=60", 59, 1),
        ("max-age=60", 60, 2),
        ("public, max-age=0", 4, 1),
        ("no-store", 5, 2),
        ("max-age=99999999", 299, 1),
    ],
)
def test_keys_are_kept_for_the_right_time(cache_control, seconds, fetches):
    site = Site(cache_control=cache_control)
    verifier = site.verifier()
    assert check(verifier) is BotStatus.VERIFIED
    site.now += seconds
    assert check(verifier) is BotStatus.VERIFIED
    assert site.fetches == fetches


def test_an_unlisted_key_causes_one_fetch_a_minute():
    site = Site(UNLISTED)
    verifier = site.verifier()
    for _ in range(3):
        assert check(verifier) is BotStatus.REJECTED
    assert site.fetches == 1
    site.now += 60
    site.response = Site().response
    assert check(verifier) is BotStatus.VERIFIED
    assert site.fetches == 2


def test_a_failed_fetch_is_retried_after_a_minute():
    site = Site()
    site.up = False
    verifier = site.verifier()
    assert check(verifier) is BotStatus.UNDETERMINED
    site.up = True
    assert check(verifier) is BotStatus.UNDETERMINED
    site.now += 60
    assert check(verifier) is BotStatus.VERIFIED


@pytest.mark.parametrize("address", ["http://bot.example", "bot.example", "https://bot.example?x", "https://a@b.example"])
def test_bad_trusted_addresses_are_refused(address):
    with pytest.raises(ValueError):
        BotVerifier([address])


def test_one_string_is_not_a_list_of_agents():
    with pytest.raises(TypeError):
        BotVerifier("https://bot.example")
