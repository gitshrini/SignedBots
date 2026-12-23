"""Fetches and remembers each trusted agent's keys."""

from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from . import _reasons as reasons
from ._base import CannotBuild, build, field_value, normalize_authority
from ._fields import FieldError, InnerList, Item, parse_dictionary, serialize
from ._keys import VerificationKey, key_from_jwk

WELL_KNOWN_PATH = "/.well-known/http-message-signatures-directory"
_MEDIA_TYPE = "application/http-message-signatures-directory+json"
_DIRECTORY_TAG = "http-message-signatures-directory"
_MAX_BYTES = 64 * 1024
_MAX_SECONDS = 5
_MAX_KEYS = 50
_DEFAULT_AGE = 600.0
_MAX_AGE = 86400.0
# Without a floor, junk signatures that name a trusted agent could make this server flood that agent.
_MIN_AGE = 5.0
_RETRY_AFTER_MISS = 60.0


@dataclass(frozen=True)
class DirectoryResponse:
    """What came back when an agent's key list was requested. Header names are lower case."""

    status: int
    headers: Mapping[str, str]
    body: bytes


Fetcher = Callable[[str], DirectoryResponse | None]


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


_opener = urllib.request.build_opener(_NoRedirects)


def fetch_directory(url: str) -> DirectoryResponse | None:
    """Fetches a key list with a time limit, a size limit and no redirects. Returns None if that fails."""
    try:
        deadline = time.monotonic() + _MAX_SECONDS
        with _opener.open(url, timeout=_MAX_SECONDS) as response:
            # The timeout above only limits each read, so a server that trickles data needs its own limit.
            body = b""
            while chunk := response.read1(_MAX_BYTES + 1):
                body += chunk
                if len(body) > _MAX_BYTES or time.monotonic() > deadline:
                    return None
            names = {name.lower() for name in response.headers}
            headers = {name: ", ".join(response.headers.get_all(name)) for name in names}
            return DirectoryResponse(response.status, headers, body)
    except urllib.error.HTTPError as error:
        error.close()
        return DirectoryResponse(error.code, {}, b"")
    except (OSError, http.client.HTTPException):
        return None


@dataclass(frozen=True)
class _State:
    keys: dict[str, VerificationKey] | None
    fetched_at: float
    lifetime: float


@dataclass
class _Entry:
    lock: threading.Lock = field(default_factory=threading.Lock)
    state: _State | None = None


class KeyDirectory:
    def __init__(self, agents: set[str], fetch: Fetcher, clock: Callable[[], float], require_signed: bool) -> None:
        self._entries = {agent: _Entry() for agent in agents}
        self._fetch = fetch
        self._clock = clock
        self._require_signed = require_signed

    def find(self, agent: str, key_id: str) -> VerificationKey:
        entry = self._entries[agent]
        state = entry.state
        if state is None or self._is_stale(state, key_id):
            with entry.lock:
                state = entry.state
                if state is None or self._is_stale(state, key_id):
                    entry.state = state = self._load(agent)
        if state.keys is None:
            raise CannotBuild(reasons.DIRECTORY_UNAVAILABLE)
        if key_id not in state.keys:
            raise CannotBuild(reasons.KEY_NOT_FOUND)
        return state.keys[key_id]

    def _is_stale(self, state: _State, key_id: str) -> bool:
        age = self._clock() - state.fetched_at
        missing = state.keys is not None and key_id not in state.keys
        return age >= state.lifetime or (missing and age >= _RETRY_AFTER_MISS)

    def _load(self, agent: str) -> _State:
        # A bare host uses the standard location. An address with a path is the key list itself.
        well_known = "/" not in agent.removeprefix("https://")
        response = self._fetch(agent + WELL_KNOWN_PATH if well_known else agent)
        now = self._clock()
        keys = None
        if response is not None and response.status == 200 and (not well_known or _has_media_type(response)):
            keys = _read_keys(response.body)
        if response is None or keys is None:
            return _State(None, now, _RETRY_AFTER_MISS)
        if self._require_signed:
            keys = _signed_keys(response, agent, keys, int(now))
        return _State(keys, now, _lifetime(response))


def _has_media_type(response: DirectoryResponse) -> bool:
    return response.headers.get("content-type", "").split(";")[0].strip().lower() == _MEDIA_TYPE


def _read_keys(body: bytes) -> dict[str, VerificationKey] | None:
    try:
        document = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    entries = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        return None
    keys = (key_from_jwk(entry) for entry in entries[:_MAX_KEYS])
    return {key.id: key for key in keys if key is not None}


def _signed_keys(
    response: DirectoryResponse, agent: str, keys: dict[str, VerificationKey], now: int
) -> dict[str, VerificationKey]:
    """Keeps only the keys that signed this response, which proves the agent holds their private halves."""
    headers = response.headers
    try:
        digest = parse_dictionary(headers.get("content-digest", "")).get("sha-256")
        inputs = parse_dictionary(headers.get("signature-input", ""))
        signatures = parse_dictionary(headers.get("signature", ""))
    except FieldError:
        return {}
    if not isinstance(digest, Item) or digest.value != hashlib.sha256(response.body).digest():
        return {}

    authority = normalize_authority(agent.removeprefix("https://").split("/")[0], "https")

    def resolve(name: str, qualifier: str | None) -> str:
        if (name, qualifier) == ("@authority", "req"):
            return authority
        if name.startswith("@"):
            raise CannotBuild(reasons.UNSUPPORTED_COMPONENT)
        return field_value(headers.get(name), qualifier)

    proven: dict[str, VerificationKey] = {}
    for label, signature_input in inputs.items():
        signature = signatures.get(label)
        if not isinstance(signature_input, InnerList) or not isinstance(signature, Item):
            continue
        params = signature_input.params
        created, expires, key_id = params.get("created"), params.get("expires"), params.get("keyid")
        if params.get("tag") != _DIRECTORY_TAG or type(created) is not int or type(expires) is not int:
            continue
        if created > now or expires <= now or not isinstance(key_id, str) or not isinstance(signature.value, bytes):
            continue
        key = keys.get(key_id)
        if key is None or params.get("alg", key.algorithm) != key.algorithm:
            continue
        covered = {serialize(item) for item in signature_input.items}
        if not {'"@authority";req', '"content-digest"'} <= covered:
            continue
        try:
            data = build(signature_input, resolve)
        except CannotBuild:
            continue
        if key.verify(data, signature.value):
            proven[key.id] = key
    return proven


def _lifetime(response: DirectoryResponse) -> float:
    age = _DEFAULT_AGE
    for part in response.headers.get("cache-control", "").split(","):
        directive = part.strip().lower()
        if directive in ("no-store", "no-cache"):
            return _MIN_AGE
        seconds = directive.removeprefix("max-age=")
        if seconds != directive and seconds.isascii() and seconds.isdigit() and len(seconds) < 10:
            age = float(seconds)
    return min(max(age, _MIN_AGE), _MAX_AGE)
