"""Middleware for WSGI apps, such as Flask and Django."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ._verifier import BotVerifier, SignedRequest


class SignedBotMiddleware:
    """Checks each request and stores the answer in `environ["signed_bot"]`. It never blocks a request."""

    def __init__(self, app: Any, verifier: BotVerifier) -> None:
        self._app = app
        self._verifier = verifier

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        environ["signed_bot"] = self._verifier.verify(_to_signed_request(environ))
        body: Iterable[bytes] = self._app(environ, start_response)
        return body


def _to_signed_request(environ: dict[str, Any]) -> SignedRequest:
    headers = [(key[5:].replace("_", "-"), value) for key, value in environ.items() if key.startswith("HTTP_")]
    for key in ("CONTENT_TYPE", "CONTENT_LENGTH"):
        if environ.get(key):
            headers.append((key.replace("_", "-"), environ[key]))
    # PATH_INFO is already decoded, so only the raw values that Gunicorn and uWSGI provide can be used.
    target = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    return SignedRequest(
        environ["REQUEST_METHOD"], environ["wsgi.url_scheme"], environ.get("HTTP_HOST", ""), target, headers
    )
