import json
import pathlib

import pytest

from signedbots import BotVerifier, DirectoryResponse, SignedRequest

VECTORS = pathlib.Path(__file__).parents[2] / "vectors"
CASES = [case for path in sorted(VECTORS.glob("*.json")) for case in json.loads(path.read_text())]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_shared_case(case):
    def fetch(url):
        found = case["directories"].get(url)
        return found and DirectoryResponse(found["status"], found["headers"], found["body"].encode())

    options = case["options"]
    verifier = BotVerifier(
        options["trustedAgents"],
        max_lifetime=options.get("maxLifetimeSeconds", 86400),
        allow_legacy_agent_header=options.get("allowLegacyAgentHeader", False),
        require_signed_directory=options.get("requireSignedDirectory", False),
        fetch=fetch,
        clock=lambda: case["now"],
    )
    request = case["request"]
    result = verifier.verify(
        SignedRequest(request["method"], request["scheme"], request["authority"], request["target"], request["headers"])
    )

    assert result.status.value == case["expected"]["status"]
    assert [s.reason for s in result.signatures] == case["expected"]["reasons"]
    assert (result.agent is not None) == (case["expected"]["status"] == "verified")
