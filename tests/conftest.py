from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from llm_data_guard.config import load_config, save_config  # noqa: E402
from llm_data_guard.proxy import make_server  # noqa: E402


class MockUpstream:
    """Local mock model server recording every request it receives."""

    def __init__(self):
        self.requests: list[dict] = []
        self.responder = self.default_responder
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                body = json.loads(raw.decode("utf-8"))
                outer.requests.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
                status, resp = outer.responder(self.path, body)
                data = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @staticmethod
    def default_responder(path: str, body: dict):
        text = json.dumps(body, ensure_ascii=False)
        if path.endswith("/messages"):
            return 200, {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "echo: " + text}],
                "model": body.get("model"),
                "stop_reason": "end_turn",
            }
        return 200, {
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "model": body.get("model"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "echo: " + text}, "finish_reason": "stop"}],
        }

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def upstream():
    mock = MockUpstream()
    yield mock
    mock.close()


@pytest.fixture
def local_upstream():
    mock = MockUpstream()
    yield mock
    mock.close()


class Gateway:
    def __init__(self, cfg_path: Path):
        self.cfg_path = cfg_path
        cfg = load_config(cfg_path)
        self.server = make_server(cfg, host="127.0.0.1", port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def ctx(self):
        return self.server.ctx

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.ctx.close()


@pytest.fixture
def make_gateway(tmp_path):
    gateways = []

    def factory(**overrides):
        cfg_path = tmp_path / f"gw{len(gateways)}" / "config.json"
        cfg = load_config(cfg_path)
        for key, value in overrides.items():
            if isinstance(value, dict) and isinstance(cfg.get(key), dict):
                cfg[key].update(value)
            else:
                cfg[key] = value
        save_config(cfg, cfg_path)
        gw = Gateway(cfg_path)
        gateways.append(gw)
        return gw

    yield factory
    for gw in gateways:
        gw.close()
