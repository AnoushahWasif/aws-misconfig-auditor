import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from auditor.ollama import MAX_RESPONSE_BYTES, Ollama, OllamaError, is_loopback

type Handler = Callable[[BaseHTTPRequestHandler], None]

TAGS = {"models": [{"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b", "digest": "dae1"}]}


def _send(req: BaseHTTPRequestHandler, status: int, body: bytes, **headers: str) -> None:
    req.send_response(status)
    for key, value in headers.items():
        req.send_header(key, value)
    req.send_header("Content-Length", str(len(body)))
    req.end_headers()
    req.wfile.write(body)


def _not_found(req: BaseHTTPRequestHandler) -> None:
    _send(req, 404, b"{}")


def _json(req: BaseHTTPRequestHandler, data: Any) -> None:
    _send(req, 200, json.dumps(data).encode())


class _Server:
    def __init__(self) -> None:
        self.routes: dict[str, Handler] = {}
        self.requests: list[tuple[str, dict[str, Any] | None]] = []
        server = self

        class Handle(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _route(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                server.requests.append((self.path, body))
                server.routes.get(self.path, _not_found)(self)

            do_GET = _route  # noqa: N815
            do_POST = _route  # noqa: N815

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handle)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


@pytest.fixture
def server() -> Iterator[_Server]:
    s = _Server()
    yield s
    s.httpd.shutdown()
    s.httpd.server_close()


def _chat_answer(content: str) -> Handler:
    return lambda req: _json(req, {"message": {"role": "assistant", "content": content}})


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("127.0.0.1", True),
        ("127.8.9.10", True),
        ("::1", True),
        ("localhost", True),
        ("LOCALHOST", True),
        ("10.0.0.5", False),
        ("0.0.0.0", False),  # noqa: S104
        ("example.com", False),
        ("localhost.example.com", False),
        ("127.0.0.1.nip.io", False),
    ],
)
def test_is_loopback(host: str, loopback: bool) -> None:
    assert is_loopback(host) is loopback


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5:11434",
        "https://ollama.example.com",
        "http://169.254.169.254",
    ],
)
def test_remote_urls_need_allow_remote(url: str) -> None:
    with pytest.raises(OllamaError, match="allow-remote-llm"):
        Ollama(url)
    Ollama(url, allow_remote=True)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://127.0.0.1",
        "127.0.0.1:11434",
        "http://",
        "http://user:pw@127.0.0.1:11434",
        "http://127.0.0.1:11434/api",
        "http://127.0.0.1:11434/?x=1",
    ],
)
def test_malformed_urls_are_refused(url: str) -> None:
    with pytest.raises(OllamaError):
        Ollama(url, allow_remote=True)


def test_chat_sends_one_turn_with_the_schema(server: _Server) -> None:
    server.routes["/api/chat"] = _chat_answer('{"summary": "x"}')
    schema = {"type": "object"}
    answer = Ollama(server.url).chat("m", "system text", "user text", schema)
    assert answer == '{"summary": "x"}'
    path, body = server.requests[0]
    assert path == "/api/chat"
    assert body == {
        "model": "m",
        "messages": [
            {"role": "system", "content": "system text"},
            {"role": "user", "content": "user text"},
        ],
        "stream": False,
        "format": schema,
        "options": {"temperature": 0},
    }


def test_model_digest(server: _Server) -> None:
    server.routes["/api/tags"] = lambda req: _json(req, TAGS)
    assert Ollama(server.url).model_digest("qwen2.5-coder:7b") == "dae1"
    with pytest.raises(OllamaError, match="isn't installed"):
        Ollama(server.url).model_digest("llama9")


def test_redirects_are_not_followed(server: _Server) -> None:
    server.routes["/api/chat"] = lambda req: _send(
        req, 307, b"", Location="http://10.0.0.5:11434/api/chat"
    )
    with pytest.raises(OllamaError, match="HTTP 307"):
        Ollama(server.url).chat("m", "s", "u", {})
    assert len(server.requests) == 1


def test_proxy_from_the_environment_is_ignored(
    server: _Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.routes["/api/chat"] = _chat_answer("ok")
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://10.255.255.1:3128")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert os.environ["HTTP_PROXY"]
    assert Ollama(server.url, timeout=5).chat("m", "s", "u", {}) == "ok"


def test_slow_server_times_out(server: _Server) -> None:
    def slow(req: BaseHTTPRequestHandler) -> None:
        time.sleep(1.5)
        _json(req, {})

    server.routes["/api/chat"] = slow
    with pytest.raises(OllamaError, match="longer than 0.5 seconds"):
        Ollama(server.url, timeout=0.5).chat("m", "s", "u", {})


def test_dripping_server_hits_the_overall_deadline(server: _Server) -> None:
    def drip(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        req.send_header("Content-Length", "100000")
        req.end_headers()
        for _ in range(100):
            req.wfile.write(b" " * 1000)
            req.wfile.flush()
            time.sleep(0.05)

    server.routes["/api/chat"] = drip
    started = time.monotonic()
    with pytest.raises(OllamaError, match="longer than"):
        Ollama(server.url, timeout=1).chat("m", "s", "u", {})
    # Each read is under the timeout, but the whole answer would take 5 seconds.
    assert time.monotonic() - started < 3


def test_oversized_answer_is_refused(server: _Server) -> None:
    server.routes["/api/chat"] = lambda req: _send(req, 200, b" " * (MAX_RESPONSE_BYTES + 10))
    with pytest.raises(OllamaError, match="over"):
        Ollama(server.url).chat("m", "s", "u", {})


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"<html>secret page</html>", "isn't JSON"),
        (b"[1, 2]", "isn't a JSON object"),
        (b'{"message": {"content": 5}}', "no message content"),
        (b'{"done": true}', "no message content"),
    ],
)
def test_bad_answers(server: _Server, body: bytes, message: str) -> None:
    server.routes["/api/chat"] = lambda req: _send(req, 200, body)
    with pytest.raises(OllamaError, match=message) as error:
        Ollama(server.url).chat("m", "s", "u", {})
    assert "secret" not in str(error.value)


def test_http_error_does_not_echo_the_body(server: _Server) -> None:
    server.routes["/api/chat"] = lambda req: _send(req, 500, b"model crashed: secret details")
    with pytest.raises(OllamaError, match="HTTP 500") as error:
        Ollama(server.url).chat("m", "s", "u", {})
    assert "secret" not in str(error.value)


def test_nothing_listening() -> None:
    with pytest.raises(OllamaError, match="can't reach Ollama"):
        # Port 9 (discard) is almost never open on a test machine.
        Ollama("http://127.0.0.1:9", timeout=2).chat("m", "s", "u", {})


@pytest.mark.skipif(
    os.environ.get("AUDITOR_LIVE_OLLAMA") != "1", reason="set AUDITOR_LIVE_OLLAMA=1 to use Ollama"
)
def test_live_ollama() -> None:
    client = Ollama(timeout=120)
    assert client.model_digest("qwen2.5-coder:3b")
    schema = {
        "type": "object",
        "properties": {"answer": {"type": "integer"}},
        "required": ["answer"],
    }
    content = client.chat("qwen2.5-coder:3b", "Reply in JSON.", "What is 2 + 3?", schema)
    assert json.loads(content) == {"answer": 5}
