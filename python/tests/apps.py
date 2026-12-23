"""The same small app in three frameworks. Each returns the answer it was given, for test_frameworks.py."""

import json
import pathlib

import django
from django.conf import settings
from django.core.asgi import get_asgi_application
from django.core.wsgi import get_wsgi_application
from django.http import HttpResponse
from django.urls import re_path
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from flask import Flask, request

from signedbots import BotVerifier, DirectoryResponse, asgi, wsgi

CASES = json.loads((pathlib.Path(__file__).parents[2] / "vectors" / "generated.json").read_text())
CASE = next(case for case in CASES if case["name"] == "ed25519")


def fetch(url):
    found = CASE["directories"][url]
    return DirectoryResponse(found["status"], found["headers"], found["body"].encode())


verifier = BotVerifier(["https://bot.example"], fetch=fetch, clock=lambda: CASE["now"])


def text(result):
    return json.dumps([result.status.value, [s.reason for s in result.signatures]])


fastapi_app = FastAPI()
fastapi_app.add_middleware(asgi.SignedBotMiddleware, verifier=verifier)


@fastapi_app.get("/{path:path}")
def fastapi_view(request: Request):
    return PlainTextResponse(text(request.scope["signed_bot"]))


flask_app = Flask(__name__)
flask_app.wsgi_app = wsgi.SignedBotMiddleware(flask_app.wsgi_app, verifier)


@flask_app.get("/<path:path>")
def flask_view(path):
    return text(request.environ["signed_bot"])


def django_view(request):
    source = request.scope if hasattr(request, "scope") else request.environ
    return HttpResponse(text(source["signed_bot"]))


urlpatterns = [re_path("", django_view)]
settings.configure(ROOT_URLCONF=__name__, ALLOWED_HOSTS=["*"], SECRET_KEY="test")
django.setup()
django_asgi = asgi.SignedBotMiddleware(get_asgi_application(), verifier)
django_wsgi = wsgi.SignedBotMiddleware(get_wsgi_application(), verifier)
