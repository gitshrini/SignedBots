"""Sends shared cases to real servers, because the raw request path depends on the server."""

import json
import pathlib
import socket
import subprocess
import sys
import time

import pytest

for module in ("django", "fastapi", "flask", "gunicorn", "uvicorn"):
    pytest.importorskip(module)

HERE = pathlib.Path(__file__).parent
CASES = {c["name"]: c for c in json.loads((HERE.parents[1] / "vectors" / "generated.json").read_text())}
NAMES = ["ed25519", "legacy agent header", "escaped path is kept as sent", "changed path", "changed query", "expired", "two valid signatures", "no signature"]  # fmt: skip


@pytest.fixture(
    scope="module",
    params=[("uvicorn", "fastapi_app"), ("uvicorn", "django_asgi"), ("gunicorn", "flask_app"), ("gunicorn", "django_wsgi")],
    ids="-".join,
)
def port(request):
    server, app = request.param
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        number = probe.getsockname()[1]
    bind = ["--port", str(number)] if server == "uvicorn" else ["--bind", f"127.0.0.1:{number}"]
    path = f"import sys; sys.path[:0] = {[str(HERE), str(HERE.parent / 'src')]!r}; import runpy; runpy.run_module({server!r}, run_name='__main__')"
    process = subprocess.Popen([sys.executable, "-c", path, f"apps:{app}", *bind], stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", number), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        yield number
    finally:
        process.terminate()
        process.wait()


@pytest.mark.parametrize("name", NAMES)
def test_server_gives_the_expected_answer(port, name):
    request = CASES[name]["request"]
    lines = [f"GET {request['target']} HTTP/1.0", f"Host: {request['authority']}"]
    lines += [f"{header}: {value}" for header, value in request["headers"]]
    with socket.create_connection(("127.0.0.1", port), 5) as connection:
        connection.sendall("\r\n".join([*lines, "", ""]).encode())
        with connection.makefile("rb") as reader:
            body = reader.read().partition(b"\r\n\r\n")[2]
    expected = CASES[name]["expected"]
    assert json.loads(body) == [expected["status"], expected["reasons"]]
