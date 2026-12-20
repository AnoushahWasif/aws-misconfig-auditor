"""A real HTTP server on a random local port, standing in for Ollama in tests."""

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

type Handler = Callable[[BaseHTTPRequestHandler], None]

TAGS = {"models": [{"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b", "digest": "dae1"}]}


def send(req: BaseHTTPRequestHandler, status: int, body: bytes, **headers: str) -> None:
    req.send_response(status)
    for key, value in headers.items():
        req.send_header(key, value)
    req.send_header("Content-Length", str(len(body)))
    req.end_headers()
    req.wfile.write(body)


def not_found(req: BaseHTTPRequestHandler) -> None:
    send(req, 404, b"{}")


def send_json(req: BaseHTTPRequestHandler, data: Any) -> None:
    send(req, 200, json.dumps(data).encode())


class FakeOllama:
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
                server.routes.get(self.path, not_found)(self)

            do_GET = _route  # noqa: N815
            do_POST = _route  # noqa: N815

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handle)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def chat_answer(content: str) -> Handler:
    return lambda req: send_json(req, {"message": {"role": "assistant", "content": content}})
