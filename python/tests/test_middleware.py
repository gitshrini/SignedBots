import asyncio
import json
import pathlib

import pytest

from signedbots import BotStatus, BotVerifier, DirectoryResponse, asgi, wsgi

CASES = {
    case["name"]: case
    for case in json.loads((pathlib.Path(__file__).parents[2] / "vectors" / "generated.json").read_text())
}


def verifier(case):
    def fetch(url):
        found = case["directories"][url]
        return DirectoryResponse(found["status"], found["headers"], found["body"].encode())

    return BotVerifier(["https://bot.example"], fetch=fetch, clock=lambda: case["now"])


def through_asgi(case, raw=True):
    request = case["request"]
    path, _, query = request["target"].partition("?")
    headers = [("host", request["authority"]), *request["headers"]]
    scope = {
        "type": "http", "method": request["method"], "scheme": request["scheme"], "path": "/decoded",
        "query_string": query.encode(), "headers": [(n.lower().encode(), v.encode()) for n, v in headers],
    }  # fmt: skip
    if raw:
        scope["raw_path"] = path.encode()
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["signed_bot"])

    asyncio.run(asgi.SignedBotMiddleware(app, verifier(case))(scope, None, None))
    return seen[0]


def through_wsgi(case, raw=True):
    request = case["request"]
    environ = {
        "REQUEST_METHOD": request["method"], "wsgi.url_scheme": request["scheme"],
        "HTTP_HOST": request["authority"], "PATH_INFO": "/decoded",
    }  # fmt: skip
    environ |= {"HTTP_" + n.upper().replace("-", "_"): v for n, v in request["headers"]}
    if raw:
        environ["RAW_URI"] = request["target"]
    seen = []

    def app(environ, start_response):
        seen.append(environ["signed_bot"])
        return []

    wsgi.SignedBotMiddleware(app, verifier(case))(environ, None)
    return seen[0]


@pytest.mark.parametrize("through", [through_asgi, through_wsgi])
@pytest.mark.parametrize("name", ["ed25519", "every request component", "escaped path is kept as sent", "changed path", "no signature"])
def test_middleware_passes_on_the_answer(through, name):
    assert through(CASES[name]).status.value == CASES[name]["expected"]["status"]


@pytest.mark.parametrize("through", [through_asgi, through_wsgi])
def test_a_decoded_path_is_never_used(through):
    result = through(CASES["escaped path is kept as sent"], raw=False)
    assert result.status is BotStatus.REJECTED
    assert result.signatures[0].reason == "missing_component"
