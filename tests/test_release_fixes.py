"""Tests for the release-blocking fixes (streaming, Responses API, hardening, redaction, CLI)."""

from __future__ import annotations

import http.client
import json
import os
import socket
import sqlite3
import stat
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from llm_data_guard.canary import CanaryStore, strip_canary
from llm_data_guard.config import egress_allowed, is_loopback_host, load_config, transport_allowed
from llm_data_guard.desensitizer import Desensitizer, redact_json, restore_json
from llm_data_guard.integrity import check_integrity, request_text, response_text
from llm_data_guard.proxy import ListenHostError, make_server
from llm_data_guard.streaming import to_sse

ROOT = Path(__file__).resolve().parents[1]


def post(url: str, body: dict, headers: dict | None = None):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if hdrs.get("content-type", "").startswith("text/event-stream"):
                return resp.status, hdrs, raw.decode("utf-8")
            return resp.status, hdrs, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = raw
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, parsed


def parse_sse(text: str) -> list[tuple[str | None, object]]:
    events = []
    for block in text.strip().split("\n\n"):
        event = None
        data_lines = []
        for line in block.splitlines():
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if not data_lines:
            continue
        data = "\n".join(data_lines)
        events.append((event, data if data == "[DONE]" else json.loads(data)))
    return events


def raw_request(url: str, request_bytes: bytes) -> tuple[int, bytes]:
    parts = urllib.parse.urlsplit(url)
    with socket.create_connection((parts.hostname, parts.port), timeout=10) as sock:
        sock.sendall(request_bytes)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = int(head.split()[1])
    return status, body


import urllib.parse  # noqa: E402

# ------------------------------------------------------------------ streaming


def test_chat_stream_restores_tool_calls_usage_and_finish(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})

    def responder(path, body):
        sent = json.dumps(body, ensure_ascii=False)
        token = sent.split("__LDG_")[1].split("__")[0]
        placeholder = f"__LDG_{token}__"
        return 200, {
            "id": "chatcmpl-9",
            "object": "chat.completion",
            "created": 1,
            "model": "m",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "reasoning_content": "thinking about " + placeholder,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": "lookup", "arguments": json.dumps({"email": placeholder})},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
        }

    upstream.responder = responder
    status, headers, text = post(
        gw.url + "/v1/chat/completions",
        {"model": "m", "stream": True, "messages": [{"role": "user", "content": "mail alice@example.com"}]},
    )
    assert status == 200
    assert headers["content-type"].startswith("text/event-stream")
    assert upstream.requests[0]["body"]["stream"] is False
    assert "alice@example.com" not in json.dumps(upstream.requests[0]["body"])
    events = parse_sse(text)
    assert events[-1][1] == "[DONE]"
    chunks = [e[1] for e in events[:-1]]
    assert all(c["object"] == "chat.completion.chunk" for c in chunks)
    args = "".join(
        tc["function"].get("arguments", "") for c in chunks if c["choices"] for tc in c["choices"][0]["delta"].get("tool_calls", [])
    )
    assert json.loads(args) == {"email": "alice@example.com"}
    names = [tc["function"].get("name") for c in chunks for tc in (c["choices"][0]["delta"].get("tool_calls", []) if c["choices"] else [])]
    assert "lookup" in names
    reasoning = "".join(c["choices"][0]["delta"].get("reasoning_content", "") for c in chunks if c["choices"])
    assert reasoning == "thinking about alice@example.com"
    assert any(c["choices"] and c["choices"][0]["finish_reason"] == "tool_calls" for c in chunks)
    assert any(c.get("usage", {}).get("total_tokens") == 7 for c in chunks)
    assert "LDG-CANARY" not in text


def test_anthropic_stream_preserves_thinking_tools_and_stop(make_gateway, upstream):
    gw = make_gateway(upstreams={"anthropic": upstream.url})
    upstream.responder = lambda path, body: (
        200,
        {
            "id": "msg_2",
            "type": "message",
            "role": "assistant",
            "model": "claude",
            "content": [
                {"type": "thinking", "thinking": "ponder bob@example.org", "signature": "sig123"},
                {"type": "text", "text": "hello bob@example.org"},
                {"type": "tool_use", "id": "toolu_1", "name": "send", "input": {"to": "bob@example.org"}},
            ],
            "stop_reason": "tool_use",
            "stop_sequence": None,
            "usage": {"input_tokens": 5, "output_tokens": 9},
        },
    )
    status, headers, text = post(
        gw.url + "/v1/messages?beta=true",
        {"model": "claude", "max_tokens": 10, "stream": True, "messages": [{"role": "user", "content": "bob@example.org"}]},
    )
    assert status == 200
    assert upstream.requests[0]["path"] == "/v1/messages?beta=true"
    events = parse_sse(text)
    kinds = [e[1]["type"] for e in events]
    assert kinds[0] == "message_start" and kinds[-1] == "message_stop"
    assert all(e[0] == e[1]["type"] for e in events)
    thinking = "".join(
        e[1]["delta"]["thinking"] for e in events if e[1]["type"] == "content_block_delta" and e[1]["delta"]["type"] == "thinking_delta"
    )
    assert thinking == "ponder bob@example.org"
    assert any(e[1].get("delta", {}).get("signature") == "sig123" for e in events if e[1]["type"] == "content_block_delta")
    partial = "".join(
        e[1]["delta"]["partial_json"]
        for e in events
        if e[1]["type"] == "content_block_delta" and e[1]["delta"]["type"] == "input_json_delta"
    )
    assert json.loads(partial) == {"to": "bob@example.org"}
    starts = [e[1]["content_block"] for e in events if e[1]["type"] == "content_block_start"]
    assert [b["type"] for b in starts] == ["thinking", "text", "tool_use"]
    assert starts[2]["name"] == "send" and starts[2]["id"] == "toolu_1"
    md = [e[1] for e in events if e[1]["type"] == "message_delta"][0]
    assert md["delta"]["stop_reason"] == "tool_use"
    assert md["usage"]["output_tokens"] == 9


def test_stream_error_stays_json(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    status, headers, resp = post(
        gw.url + "/v1/chat/completions",
        {"model": "m", "stream": True, "messages": []},
        {"X-LDG-Sensitivity": "confidential"},
    )
    assert status == 403
    assert isinstance(resp, dict) and "error" in resp
    upstream.responder = lambda path, body: (429, {"error": {"message": "slow down"}})
    status, headers, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "stream": True, "messages": []})
    assert status == 429
    assert resp["error"]["message"] == "slow down"
    assert headers["content-type"].startswith("application/json")


def test_responses_stream_events():
    resp = {
        "id": "resp_1",
        "object": "response",
        "status": "completed",
        "output": [
            {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "why"}]},
            {"type": "message", "id": "msg_1", "role": "assistant", "content": [{"type": "output_text", "text": "hi"}]},
            {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "f", "arguments": '{"a":1}'},
        ],
        "usage": {"input_tokens": 1, "output_tokens": 2},
    }
    events = parse_sse(to_sse("responses", resp))
    types = [e[1]["type"] for e in events]
    assert types[0] == "response.created" and types[-1] == "response.completed"
    assert "response.output_text.delta" in types
    assert "response.function_call_arguments.done" in types
    assert "response.reasoning_summary_text.delta" in types
    assert [e[1]["sequence_number"] for e in events] == list(range(len(events)))
    assert events[-1][1]["response"]["usage"]["output_tokens"] == 2


# ------------------------------------------------------- responses / count_tokens


def test_responses_api_pipeline(make_gateway, upstream):
    gw = make_gateway(
        upstreams={"openai": upstream.url},
        rules={"terms": [{"value": "Nightingale", "sensitivity": "internal"}], "regex": []},
    )

    def responder(path, body):
        return 200, {
            "id": "resp_1",
            "object": "response",
            "status": "completed",
            "model": body.get("model"),
            "output": [
                {
                    "type": "message",
                    "id": "msg_1",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "echo " + json.dumps(body, ensure_ascii=False)}],
                },
                {
                    "type": "function_call",
                    "id": "fc_1",
                    "call_id": "call_1",
                    "name": "lookup",
                    "arguments": json.dumps({"q": "Nightingale"}, ensure_ascii=False),
                },
            ],
        }

    upstream.responder = responder
    body = {
        "model": "gpt",
        "instructions": "Be brief",
        "input": [
            {"role": "user", "content": [{"type": "input_text", "text": "Nightingale alice@example.com"}]},
            {"type": "function_call", "call_id": "call_0", "name": "lookup", "arguments": '{"q": "Nightingale"}'},
            {"type": "function_call_output", "call_id": "call_0", "output": "Nightingale result"},
        ],
        "tools": [{"type": "function", "name": "lookup", "parameters": {"type": "object", "properties": {}}}],
    }
    status, headers, resp = post(gw.url + "/v1/responses", body)
    assert status == 200
    sent = upstream.requests[0]
    assert sent["path"] == "/v1/responses"
    sent_text = json.dumps(sent["body"], ensure_ascii=False)
    assert "Nightingale" not in sent_text and "alice@example.com" not in sent_text
    assert sent["body"]["instructions"].startswith("Be brief")
    assert "LDG-CANARY-" in sent["body"]["instructions"]
    assert sent["body"]["tools"][0]["name"] == "lookup"
    text = resp["output"][0]["content"][0]["text"]
    assert "Nightingale" in text and "alice@example.com" in text
    assert "LDG-CANARY" not in text
    assert json.loads(resp["output"][1]["arguments"]) == {"q": "Nightingale"}
    assert headers["x-ldg-route"] == "cloud"

    status, headers, text = post(gw.url + "/v1/responses", {**body, "stream": True})
    assert status == 200 and headers["content-type"].startswith("text/event-stream")
    events = parse_sse(text)
    assert events[-1][1]["type"] == "response.completed"
    done = [e[1] for e in events if e[1]["type"] == "response.function_call_arguments.done"]
    assert json.loads(done[0]["arguments"]) == {"q": "Nightingale"}


def test_count_tokens_redacts_routes_and_keeps_query(make_gateway, upstream):
    gw = make_gateway(upstreams={"anthropic": upstream.url})
    upstream.responder = lambda path, body: (200, {"input_tokens": 42})
    body = {"model": "claude", "system": "sys", "messages": [{"role": "user", "content": "alice@example.com"}]}
    status, headers, resp = post(gw.url + "/v1/messages/count_tokens?beta=true", body)
    assert status == 200
    assert resp == {"input_tokens": 42}
    assert upstream.requests[0]["path"] == "/v1/messages/count_tokens?beta=true"
    assert "alice@example.com" not in json.dumps(upstream.requests[0]["body"])
    assert headers["x-ldg-integrity-status"] == "DISABLED"
    status, _, _ = post(gw.url + "/v1/messages/count_tokens", body, {"X-LDG-Sensitivity": "confidential"})
    assert status == 403


def test_responses_integrity_extraction():
    req = {"instructions": "x", "input": "id,v\nA1,1\nA2,2\nA3,3"}
    assert "A2" in request_text(req)
    resp = {"output": [{"type": "message", "content": [{"type": "output_text", "text": "id,v\nA1,1\nA3,3"}]}]}
    assert check_integrity(request_text(req), response_text(resp)).status == "INTEGRITY_WARNING"


# ------------------------------------------------------------------ hardening


def test_loopback_detection_uses_ipaddress():
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("127.8.9.10")
    assert is_loopback_host("localhost")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")
    assert not is_loopback_host("127.example.com")
    assert not is_loopback_host("localhost.evil.com")
    cfg = {"egress_allowlist": []}
    assert not egress_allowed(cfg, "http://127.example.com/")
    assert transport_allowed("http://127.0.0.1:1")
    assert transport_allowed("http://192.168.1.5:1")
    assert not transport_allowed("http://api.example.com")
    assert transport_allowed("https://api.example.com")


def test_non_loopback_bind_refused_without_opt_in(tmp_path):
    cfg = load_config(tmp_path / "c.json", create=True)
    with pytest.raises(ListenHostError):
        make_server(cfg, host="0.0.0.0", port=0)
    with pytest.raises(ListenHostError):
        make_server(cfg, host="127.example.com", port=0)
    server = make_server(cfg, host="127.0.0.1", port=0)
    server.server_close()
    server.ctx.close()


def test_origin_and_host_headers_rejected(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    status, _, resp = post(gw.url + "/v1/chat/completions", body, {"Origin": "https://evil.example"})
    assert status == 403
    port = gw.server.server_address[1]
    payload = json.dumps(body)
    status, _ = raw_request(
        gw.url,
        (
            f"POST /v1/chat/completions HTTP/1.1\r\nHost: evil.example:{port}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n{payload}"
        ).encode(),
    )
    assert status == 403
    status, _ = raw_request(gw.url, b"GET /health HTTP/1.1\r\nHost: 127.example.com\r\nConnection: close\r\n\r\n")
    assert status == 403
    status, _ = raw_request(gw.url, f"GET /health HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n".encode())
    assert status == 200
    assert upstream.requests == []


def test_chunked_negative_length_and_bad_length(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    port = gw.server.server_address[1]
    payload = json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi"}]}).encode()
    half = len(payload) // 2
    chunks = b""
    for part in (payload[:half], payload[half:]):
        chunks += f"{len(part):x}\r\n".encode() + part + b"\r\n"
    chunks += b"0\r\n\r\n"
    status, body = raw_request(
        gw.url,
        (
            f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        ).encode()
        + chunks,
    )
    assert status == 200, body
    assert len(upstream.requests) == 1
    status, body = raw_request(
        gw.url,
        f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: -5\r\nConnection: close\r\n\r\n".encode(),
    )
    assert status == 400
    assert b"negative" in body


def test_upstream_redirect_not_followed(make_gateway, upstream, local_upstream):
    class Redirector(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(n)
            self.send_response(302)
            self.send_header("Location", local_upstream.url + "/v1/chat/completions")
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        gw2 = make_gateway(upstreams={"openai": f"http://127.0.0.1:{srv.server_address[1]}"})
        status, _, resp = post(gw2.url + "/v1/chat/completions", {"model": "m", "messages": []})
        assert status == 502
        assert "redirect" in resp["error"]["message"]
        assert local_upstream.requests == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_http_public_upstream_blocked(make_gateway):
    gw = make_gateway(upstreams={"openai": "http://upstream.example.com"}, egress_allowlist=["upstream.example.com"])
    status, _, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "messages": []})
    assert status == 403
    assert "https" in resp["error"]["message"]


def test_local_fallback_credentials_and_model(make_gateway, upstream, local_upstream, monkeypatch):
    rules = {"terms": [{"value": "TopSecretPlan", "sensitivity": "confidential"}], "regex": []}
    gw = make_gateway(
        upstreams={"openai": upstream.url}, rules=rules, local_fallback_url=local_upstream.url, local_fallback_model="local-m"
    )
    monkeypatch.setenv("LDG_LOCAL_FALLBACK_API_KEY", "local-key")
    body = {"model": "cloud-m", "messages": [{"role": "user", "content": "TopSecretPlan"}]}
    status, headers, resp = post(
        gw.url + "/v1/chat/completions", body, {"Authorization": "Bearer cloud-secret", "x-api-key": "cloud-secret"}
    )
    assert status == 200 and headers["x-ldg-route"] == "local"
    sent = local_upstream.requests[0]
    lowered = {k.lower(): v for k, v in sent["headers"].items()}
    assert "cloud-secret" not in json.dumps(lowered)
    assert lowered.get("authorization") == "Bearer local-key"
    assert sent["body"]["model"] == "local-m"
    assert "LDG-CANARY" not in json.dumps(sent["body"])
    assert gw.ctx.canaries.list() == [] or all(c["injections"] == 0 for c in gw.ctx.canaries.list())


# ------------------------------------------------------------------ redaction


def test_protocol_fields_not_redacted_but_content_is():
    d = Desensitizer(terms=[{"value": "Nightingale", "sensitivity": "confidential"}])
    payload = {
        "model": "Nightingale-v1",
        "system": [{"type": "text", "text": "system Nightingale"}],
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "hello Nightingale"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "Nightingale" + "A" * 10}},
                    {"type": "tool_result", "tool_use_id": "toolu_Nightingale", "content": "Nightingale output"},
                ],
            },
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "Nightingale", "signature": "Nightingale-sig"},
                    {"type": "redacted_thinking", "data": "Nightingale"},
                    {"type": "tool_use", "id": "toolu_2", "name": "Nightingale", "input": {"q": "Nightingale"}},
                ],
            },
        ],
        "tools": [{"name": "Nightingale", "input_schema": {"type": "object", "properties": {"Nightingale": {"type": "string"}}}}],
        "reasoning": {"encrypted_content": "Nightingale"},
    }
    red, state = redact_json(payload, d)
    assert red["model"] == "Nightingale-v1"
    assert red["messages"][0]["content"][1]["source"]["data"].startswith("Nightingale")
    assert red["messages"][0]["content"][2]["tool_use_id"] == "toolu_Nightingale"
    assert red["messages"][1]["content"][0]["signature"] == "Nightingale-sig"
    assert red["messages"][1]["content"][2]["name"] == "Nightingale"
    assert red["tools"][0]["name"] == "Nightingale"
    assert "Nightingale" in red["tools"][0]["input_schema"]["properties"]
    assert red["reasoning"]["encrypted_content"] == "Nightingale"
    assert "Nightingale" not in red["system"][0]["text"]
    assert "Nightingale" not in red["messages"][0]["content"][0]["text"]
    assert "Nightingale" not in red["messages"][0]["content"][2]["content"]
    assert "Nightingale" not in red["messages"][1]["content"][0]["thinking"]
    assert "Nightingale" not in red["messages"][1]["content"][2]["input"]["q"]
    assert restore_json(red, state.mapping) == payload


def test_embedded_json_arguments_keep_valid_escaping():
    d = Desensitizer(terms=[{"value": 'say "hi" \\ path', "sensitivity": "confidential"}])
    args = json.dumps({"cmd": 'say "hi" \\ path', "n": 1}, ensure_ascii=False)
    payload = {
        "messages": [{"role": "assistant", "tool_calls": [{"id": "c", "type": "function", "function": {"name": "run", "arguments": args}}]}]
    }
    red, state = redact_json(payload, d)
    red_args = red["messages"][0]["tool_calls"][0]["function"]["arguments"]
    parsed = json.loads(red_args)
    assert "say" not in parsed["cmd"]
    restored = restore_json(red, state.mapping)
    assert json.loads(restored["messages"][0]["tool_calls"][0]["function"]["arguments"]) == json.loads(args)


def test_json_escaped_chinese_term_detected():
    d = Desensitizer(terms=[{"value": "催化剂配方", "sensitivity": "confidential"}])
    escaped = json.dumps("催化剂配方", ensure_ascii=True)[1:-1]
    text = "note " + escaped + " end"
    assert d.classify(text) == "confidential"
    res = d.redact(text)
    assert escaped not in res.text
    assert restore_json(res.text, res.mapping) == text


def test_overlap_union_keeps_highest_sensitivity():
    d = Desensitizer(terms=[{"value": "abc", "sensitivity": "internal"}, {"value": "bcdef", "sensitivity": "confidential"}])
    matches = d.find_matches("xx abcdef yy")
    assert len(matches) == 1
    assert matches[0].value == "abcdef"
    assert matches[0].sensitivity == "confidential"
    res = d.redact("xx abcdef yy")
    assert res.text == "xx __LDG_001__ yy"
    assert res.mapping["__LDG_001__"] == "abcdef"


def test_placeholder_collision_avoided():
    d = Desensitizer(terms=[{"value": "secret", "sensitivity": "internal"}])
    payload = {"messages": [{"role": "user", "content": "literal __LDG_001__ plus secret"}]}
    red, state = redact_json(payload, d)
    token = next(iter(state.mapping))
    assert token != "__LDG_001__"
    assert "__LDG_001__" in red["messages"][0]["content"]
    assert restore_json(red, state.mapping) == payload


# ------------------------------------------------------------------ canary


def test_canary_opaque_and_stripped(make_gateway, upstream, tmp_path):
    store = CanaryStore(tmp_path / "guard.db")
    c = store.create("ProjectZephyr", "session-alpha")
    store.close()
    assert "Zephyr" not in c["token"] and "alpha" not in c["token"].lower().replace("a", "", 0)
    assert "PROJECTZEPHYR" not in c["token"].upper()
    gw = make_gateway(upstreams={"openai": upstream.url}, canary={"enabled": True, "project": "ProjectZephyr"})
    status, _, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    sent = json.dumps(upstream.requests[0]["body"])
    token = gw.ctx.canaries.list()[0]["token"]
    assert token in sent
    assert "Zephyr" not in sent and "ProjectZephyr" not in sent
    assert "LDG-CANARY" not in json.dumps(resp)
    assert strip_canary({"a": f"x [ldg-trace {token}] y"}) == {"a": "x y"}


# ------------------------------------------------------------------ config reload / permissions


def test_config_reload_keeps_last_good_rules(make_gateway, upstream):
    rules = {"terms": [{"value": "KeepMeSecret", "sensitivity": "internal"}], "regex": []}
    gw = make_gateway(upstreams={"openai": upstream.url}, rules=rules)
    body = {"model": "m", "messages": [{"role": "user", "content": "KeepMeSecret"}]}
    assert post(gw.url + "/v1/chat/completions", body)[0] == 200
    assert "KeepMeSecret" not in json.dumps(upstream.requests[-1]["body"])
    gw.cfg_path.write_text("{ broken json", encoding="utf-8")
    assert post(gw.url + "/v1/chat/completions", body)[0] == 200
    assert "KeepMeSecret" not in json.dumps(upstream.requests[-1]["body"])


def test_broken_config_never_loaded_fails_closed(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    gw.ctx._last_good_cfg = None
    gw.cfg_path.write_text("{ broken", encoding="utf-8")
    gw.ctx._last_mtime = None
    status, _, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "x"}]})
    assert status == 503
    assert upstream.requests == []


def test_storage_permissions(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    post(gw.url + "/v1/chat/completions", {"model": "m", "messages": []})
    directory = gw.ctx.db_path.parent
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(gw.ctx.db_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(gw.ctx.ledger_path.stat().st_mode) == 0o600


# ------------------------------------------------------------------ integrity


def test_integrity_ignores_summaries_lists_and_colors():
    csv_in = "id,compound,yield\nS001,a,10\nS002,b,20\nS003,c,30"
    assert check_integrity(csv_in, "The table lists three compounds with yields between 10 and 30.").status == "OK"
    coding = "Please do:\n- write tests\n- run lint\n- fix typing\n- update docs"
    assert check_integrity(coding, "- done\n- ok").status == "NOT_APPLICABLE"
    colors = "Use #ff0000 for errors, #00ff00 for ok, #0000ff for info and #ffaa00 for warnings"
    assert check_integrity(colors, "Use red, green and blue.").status == "NOT_APPLICABLE"
    # transformed copy with overlap still warns
    assert check_integrity(csv_in, "id,compound,yield\nS001,a,10\nS003,c,30").status == "INTEGRITY_WARNING"
    # strict compares counts of same-kind structures
    other = "id,compound,yield\nX1,a,10\nX2,b,20"
    assert check_integrity(csv_in, other).status == "OK"
    assert check_integrity(csv_in, other, strict=True).status == "INTEGRITY_WARNING"


def test_integrity_not_in_body_and_audit_has_no_ids(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    csv_in = "id,compound,yield\nS001,a,10\nS002,b,20\nS003,c,30"
    upstream.responder = lambda p, b: (
        200,
        {"choices": [{"message": {"role": "assistant", "content": "id,compound,yield\nS001,a,10\nS003,c,30"}}]},
    )
    status, headers, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": csv_in}]})
    assert headers["x-ldg-integrity-status"] == "INTEGRITY_WARNING"
    assert "ldg_integrity" not in resp
    row = gw.ctx.audit.recent(1)[0]
    assert "S002" not in (row["integrity_detail"] or "")
    assert json.loads(row["integrity_detail"])["missing_id_count"] == 1


# ------------------------------------------------------------------ CLI


def run_main(cfg: Path, *args: str) -> tuple[int, str]:
    import contextlib
    import io

    from llm_data_guard.cli import main

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(["--config", str(cfg), *args])
    return code, out.getvalue()


def test_cli_masks_rules_and_supports_ids_and_from_file(tmp_path):
    cfg = tmp_path / "config.json"
    code, out = run_main(cfg, "rules", "add", "VerySecretTerm", "--sensitivity", "confidential")
    assert code == 0 and "VerySecretTerm" not in out
    f = tmp_path / "terms.txt"
    f.write_text("FileTermOne\n# comment\nFileTermTwo\n", encoding="utf-8")
    code, out = run_main(cfg, "rules", "add", "--from-file", str(f))
    assert code == 0 and "FileTermOne" not in out
    code, out = run_main(cfg, "rules", "list")
    assert "VerySecretTerm" not in out and "FileTermTwo" not in out
    ids = [r["id"] for r in json.loads(out)["terms"]]
    assert ids == ["t1", "t2", "t3"]
    code, out = run_main(cfg, "rules", "list", "--reveal")
    assert "VerySecretTerm" in out
    code, out = run_main(cfg, "rules", "remove", "t2")
    assert code == 0
    saved = json.loads(cfg.read_text())
    assert [r["value"] for r in saved["rules"]["terms"]] == ["VerySecretTerm", "FileTermTwo"]
    code, _ = run_main(cfg, "rules", "remove", "VerySecretTerm")
    assert code == 1


def test_cli_canary_masked_by_default(tmp_path):
    cfg = tmp_path / "config.json"
    run_main(cfg, "status")
    code, out = run_main(cfg, "canary", "create", "--project", "p")
    assert "LDG-CANARY-" not in out
    code, out = run_main(cfg, "canary", "list")
    assert "LDG-CANARY-" not in out
    code, out = run_main(cfg, "canary", "list", "--reveal")
    assert "LDG-CANARY-" in out


# ------------------------------------------------------------------ docs


def test_docs_and_packaging():
    assert not (ROOT / "SKILL.md").exists()
    skill = (ROOT / "skills" / "llm-data-guard" / "SKILL.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for text in (skill, readme):
        assert "pip install llm-data-guard" not in text
        assert "git+https://github.com/bingqiangfan1-collab/llm-data-guard" in text
        assert "streaming_unsupported" not in text and "ldg_integrity` field" not in text
    assert "--reveal" in skill
    assert "explicit confirmation" in skill
    assert "vendor" in skill.lower() or "vendor" in readme.lower()
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert market["plugins"][0]["name"] == "llm-data-guard"
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "SKILL.md\n" not in manifest.replace("skills/llm-data-guard/SKILL.md", "")


def test_sqlite_available():
    assert sqlite3.sqlite_version
    assert os.name
    assert http.client.HTTPConnection
