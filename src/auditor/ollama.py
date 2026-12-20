"""A small client for a local Ollama server.

The explainer sends a finding's evidence here, so the server must be on this machine unless the
caller says otherwise. Proxies from the environment and redirects are both refused, because either
could carry a request somewhere else without the URL saying so.
"""

import ipaddress
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

DEFAULT_URL = "http://127.0.0.1:11434"
MAX_RESPONSE_BYTES = 1024 * 1024


class OllamaError(Exception):
    """Ollama couldn't be used. The message never includes the response body."""


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


@dataclass(frozen=True)
class Ollama:
    url: str = DEFAULT_URL
    # Seconds for one whole request, response included.
    timeout: float = 60.0
    allow_remote: bool = False
    _opener: urllib.request.OpenerDirector = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise OllamaError("the Ollama URL must look like http://127.0.0.1:11434")
        if parts.username or parts.password or parts.query or parts.path not in ("", "/"):
            raise OllamaError("the Ollama URL must be just scheme, host and port")
        if not self.allow_remote and not is_loopback(parts.hostname):
            raise OllamaError(
                f"{parts.hostname} isn't this machine. Findings would leave it, so this needs "
                "--allow-remote-llm"
            )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        object.__setattr__(self, "_opener", opener)

    def _request(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode()
        # S310: the scheme was checked to be http or https in __post_init__.
        request = urllib.request.Request(  # noqa: S310
            self.url.rstrip("/") + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method="GET" if body is None else "POST",
        )
        deadline = time.monotonic() + self.timeout
        chunks: list[bytes] = []
        size = 0
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                # read1 returns what has arrived, so the deadline is checked between packets.
                while chunk := response.read1(64 * 1024):
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise OllamaError(f"Ollama's answer is over {MAX_RESPONSE_BYTES} bytes")
                    if time.monotonic() > deadline:
                        raise OllamaError(f"Ollama took longer than {self.timeout:g} seconds")
                    chunks.append(chunk)
        except urllib.error.HTTPError as e:
            raise OllamaError(f"Ollama answered HTTP {e.code} for {path}") from None
        except TimeoutError:
            raise OllamaError(f"Ollama took longer than {self.timeout:g} seconds") from None
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise OllamaError(f"can't reach Ollama at {self.url}: {reason}") from None
        try:
            parsed = json.loads(b"".join(chunks))
        except ValueError:
            raise OllamaError(f"Ollama's answer to {path} isn't JSON") from None
        if not isinstance(parsed, dict):
            raise OllamaError(f"Ollama's answer to {path} isn't a JSON object")
        return parsed

    def chat(self, model: str, system: str, user: str, schema: dict[str, Any]) -> str:
        """One non-streamed chat turn whose answer must match the JSON schema."""
        answer = self._request(
            "/api/chat",
            {
                "model": model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "stream": False,
                "format": schema,
                "options": {"temperature": 0},
            },
        )
        message = answer.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise OllamaError("Ollama's chat answer has no message content")
        return content

    def model_digest(self, model: str) -> str:
        """The installed model's digest, so a report can say exactly which weights it used."""
        models = self._request("/api/tags").get("models")
        for entry in models if isinstance(models, list) else []:
            if isinstance(entry, dict) and model in (entry.get("name"), entry.get("model")):
                digest = entry.get("digest")
                if isinstance(digest, str):
                    return digest
        raise OllamaError(f"model {model} isn't installed in Ollama")
