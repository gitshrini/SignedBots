"""Middleware for ASGI apps, such as FastAPI, Starlette and async Django."""

from __future__ import annotations

import asyncio
from typing import Any

from ._verifier import BotVerifier, SignedRequest


class SignedBotMiddleware:
    """Checks each request and stores the answer in `scope["signed_bot"]`. It never blocks a request."""

    def __init__(self, app: Any, verifier: BotVerifier) -> None:
        self._app = app
        self._verifier = verifier

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            request = _to_signed_request(scope)
            scope = {**scope, "signed_bot": await asyncio.to_thread(self._verifier.verify, request)}
        await self._app(scope, receive, send)


def _to_signed_request(scope: dict[str, Any]) -> SignedRequest:
    headers = [(name.decode("latin-1"), value.decode("latin-1")) for name, value in scope["headers"]]
    hosts = [value for name, value in headers if name.lower() == "host"]
    raw_path, query = scope.get("raw_path"), scope.get("query_string", b"")
    # raw_path is optional in ASGI, and `path` is already decoded, so it cannot stand in for it.
    target = None
    if raw_path:
        target = raw_path.decode("latin-1").partition("?")[0] + (f"?{query.decode('latin-1')}" if query else "")
    return SignedRequest(scope["method"], scope.get("scheme", "http"), hosts[0] if len(hosts) == 1 else "", target, headers)
