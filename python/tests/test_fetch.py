import http.server
import threading
import time

import pytest

from signedbots import _directory, fetch_directory


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "/keys")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-Note", "one")
        self.send_header("x-note", "two")
        self.end_headers()
        if self.path == "/slow":
            for _ in range(20):
                self.wfile.write(b"x")
                time.sleep(0.05)
            return
        self.wfile.write(b"x" * (70_000 if self.path == "/large" else 10))

    def log_message(self, *args):
        pass


@pytest.fixture
def address():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


def test_reads_the_status_headers_and_body(address):
    response = fetch_directory(address + "/keys")
    assert (response.status, response.headers["x-note"], response.body) == (200, "one, two", b"x" * 10)


def test_does_not_follow_a_redirect(address):
    assert fetch_directory(address + "/moved").status == 302


def test_refuses_a_large_list(address):
    assert fetch_directory(address + "/large") is None


def test_gives_up_on_a_server_that_trickles_data(address, monkeypatch):
    monkeypatch.setattr(_directory, "_MAX_SECONDS", 0.2)
    assert fetch_directory(address + "/slow") is None


def test_an_unreachable_server_is_not_an_error():
    assert fetch_directory("http://127.0.0.1:1/keys") is None
