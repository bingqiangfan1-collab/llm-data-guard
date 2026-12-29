from __future__ import annotations

import json
import sqlite3
import urllib.error
import urllib.request

from llm_data_guard.notary import Notary, sha256_hex


def post(url: str, body: dict, headers: dict | None = None):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, json.loads(exc.read())


def get(url: str):
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, json.loads(resp.read())


def test_health(make_gateway):
    gw = make_gateway()
    status, body = get(gw.url + "/health")
    assert status == 200
    assert body["status"] == "ok"
    assert body["service"] == "llm-data-guard"


def test_openai_flow_desensitize_restore_canary_notary(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url, "anthropic": upstream.url})
    body = {
        "model": "gpt-test",
        "messages": [{"role": "user", "content": "Contact alice@example.com or 13900001111 from 192.168.1.20"}],
    }
    status, headers, resp = post(
        gw.url + "/v1/chat/completions", body, {"Authorization": "Bearer test-key", "X-LDG-Sensitivity": "internal"}
    )
    assert status == 200
    assert len(upstream.requests) == 1
    sent = upstream.requests[0]
    assert sent["path"] == "/v1/chat/completions"
    assert sent["headers"].get("Authorization") == "Bearer test-key"
    sent_text = json.dumps(sent["body"], ensure_ascii=False)
    for secret in ("alice@example.com", "13900001111", "192.168.1.20"):
        assert secret not in sent_text
    assert "__LDG_001__" in sent_text
    canary = sent["body"]["messages"][0]
    assert canary["role"] == "system" and "LDG-CANARY-" in canary["content"]

    content = resp["choices"][0]["message"]["content"]
    for secret in ("alice@example.com", "13900001111", "192.168.1.20"):
        assert secret in content
    assert "__LDG_" not in content

    assert headers["x-ldg-sensitivity"] == "internal"
    assert headers["x-ldg-route"] == "cloud"
    assert int(headers["x-ldg-redactions"]) == 3
    assert headers["x-ldg-integrity-status"] in {"OK", "NOT_APPLICABLE"}

    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    notary = Notary(gw.ctx.db_path, gw.ctx.ledger_path)
    entries = notary.entries()
    assert len(entries) == 1
    assert entries[0]["payload_sha256"] == sha256_hex(raw)
    assert headers["x-ldg-payload-sha256"] == sha256_hex(raw)
    assert notary.verify_chain()["ok"]
    notary.close()

    token = gw.ctx.canaries.list()[0]["token"]
    assert gw.ctx.canaries.probe("found in provider log: " + token)
    audit = gw.ctx.audit.recent(5)
    assert audit[0]["status"] == 200 and audit[0]["redactions"] == 3 and audit[0]["canary"] == token


def test_anthropic_flow(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url, "anthropic": upstream.url})
    body = {
        "model": "claude-test",
        "max_tokens": 50,
        "system": "You are helpful",
        "messages": [{"role": "user", "content": "email bob@example.org"}],
    }
    status, headers, resp = post(gw.url + "/v1/messages", body, {"x-api-key": "k", "anthropic-version": "2023-06-01"})
    assert status == 200
    sent = upstream.requests[0]
    assert sent["path"] == "/v1/messages"
    assert sent["headers"].get("X-Api-Key") == "k" or sent["headers"].get("x-api-key") == "k"
    assert "bob@example.org" not in json.dumps(sent["body"])
    assert "LDG-CANARY-" in sent["body"]["system"]
    assert "bob@example.org" in resp["content"][0]["text"]
    assert headers["x-ldg-route"] == "cloud"


def test_public_passes_through_without_redaction(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url}, default_sensitivity="public", canary={"enabled": False})
    body = {"model": "m", "messages": [{"role": "user", "content": "write a haiku about rain"}]}
    status, headers, _ = post(gw.url + "/v1/chat/completions", body)
    assert status == 200
    assert upstream.requests[0]["body"]["messages"] == body["messages"]
    assert headers["x-ldg-sensitivity"] == "public"
    assert headers["x-ldg-redactions"] == "0"

    # Content that matches an internal detector is raised to internal and redacted.
    status, headers, _ = post(
        gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "alice@example.com"}]}
    )
    assert headers["x-ldg-sensitivity"] == "internal"
    assert "alice@example.com" not in json.dumps(upstream.requests[1]["body"])


def test_confidential_fail_closed(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url, "anthropic": upstream.url})
    body = {"model": "m", "messages": [{"role": "user", "content": "secret recipe"}]}
    status, headers, resp = post(gw.url + "/v1/chat/completions", body, {"X-LDG-Sensitivity": "confidential"})
    assert status == 403
    assert headers["x-ldg-route"] == "blocked"
    assert "fail closed" in resp["error"]["message"]
    assert upstream.requests == []

    status, _, resp = post(gw.url + "/v1/messages", body, {"X-LDG-Sensitivity": "confidential"})
    assert status == 403
    assert resp["type"] == "error"
    assert upstream.requests == []
    # blocked requests are still notarized and audited
    assert gw.ctx.notary.count() == 2
    assert gw.ctx.audit.recent(1)[0]["status"] == 403


def test_confidential_rule_detected_and_local_fallback(make_gateway, upstream, local_upstream):
    rules = {"terms": [{"value": "ProjectNightingale", "sensitivity": "confidential"}], "regex": []}
    gw = make_gateway(upstreams={"openai": upstream.url}, rules=rules)
    body = {"model": "m", "messages": [{"role": "user", "content": "summarize ProjectNightingale"}]}
    status, headers, _ = post(gw.url + "/v1/chat/completions", body)
    assert status == 403
    assert headers["x-ldg-sensitivity"] == "confidential"
    assert upstream.requests == []

    gw2 = make_gateway(upstreams={"openai": upstream.url}, rules=rules, local_fallback_url=local_upstream.url)
    status, headers, resp = post(gw2.url + "/v1/chat/completions", body)
    assert status == 200
    assert headers["x-ldg-route"] == "local"
    assert upstream.requests == []
    assert len(local_upstream.requests) == 1
    # local route keeps content intact
    assert "ProjectNightingale" in json.dumps(local_upstream.requests[0]["body"])


def test_declared_public_cannot_downgrade_default_internal(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    body = {"model": "m", "messages": [{"role": "user", "content": "alice@example.com"}]}
    status, headers, _ = post(gw.url + "/v1/chat/completions", body, {"X-LDG-Sensitivity": "public"})
    assert status == 200
    assert headers["x-ldg-sensitivity"] == "internal"
    assert "alice@example.com" not in json.dumps(upstream.requests[0]["body"])


def test_egress_allowlist_blocks_unknown_host(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url}, egress_allowlist=[])
    # loopback upstream is always allowed; point to a non-loopback host name instead
    gw2 = make_gateway(upstreams={"openai": "http://example.invalid:9"}, egress_allowlist=["api.openai.com"])
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    status, _, _ = post(gw.url + "/v1/chat/completions", body)
    assert status == 200
    status, headers, resp = post(gw2.url + "/v1/chat/completions", body)
    assert status == 403
    assert "https" in resp["error"]["message"] or "allowlist" in resp["error"]["message"]


def test_silent_deletion_integrity_warning(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    csv_in = "id,compound,yield\nS001,a,10\nS002,b,20\nS003,c,30\nS004,d,40"

    def drop_row(path, body):
        return 200, {"choices": [{"message": {"role": "assistant", "content": "id,compound,yield\nS001,a,10\nS002,b,20\nS004,d,40"}}]}

    upstream.responder = drop_row
    status, headers, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": csv_in}]})
    assert status == 200
    assert headers["x-ldg-integrity-status"] == "INTEGRITY_WARNING"
    assert "ldg_integrity" not in resp
    assert gw.ctx.audit.recent(1)[0]["integrity_status"] == "INTEGRITY_WARNING"

    upstream.responder = lambda path, body: (
        200,
        {"choices": [{"message": {"role": "assistant", "content": csv_in}}]},
    )
    status, headers, resp = post(gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": csv_in}]})
    assert headers["x-ldg-integrity-status"] == "OK"
    assert "ldg_integrity" not in resp


def test_streaming_supported_and_bad_json(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    req = urllib.request.Request(
        gw.url + "/v1/chat/completions",
        data=json.dumps({"model": "m", "stream": True, "messages": []}).encode(),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200
        assert r.headers["Content-Type"].startswith("text/event-stream")
        assert b"data: [DONE]" in r.read()
    assert upstream.requests[-1]["body"]["stream"] is False
    req = urllib.request.Request(gw.url + "/v1/chat/completions", data=b"{bad", method="POST")
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("expected 400")
    except urllib.error.HTTPError as exc:
        assert exc.code == 400
    status, _, _ = post(gw.url + "/v1/unknown", {})
    assert status == 404


def test_hash_chain_tamper_detected_via_gateway_db(make_gateway, upstream):
    gw = make_gateway(upstreams={"openai": upstream.url})
    for i in range(3):
        post(gw.url + "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": f"q{i}"}]})
    notary = Notary(gw.ctx.db_path, gw.ctx.ledger_path)
    assert notary.verify_chain()["ok"]
    assert notary.count() == 3
    notary.close()
    conn = sqlite3.connect(gw.ctx.db_path)
    conn.execute("UPDATE notary_entries SET meta_json = '{\"tampered\":true}' WHERE id = 2")
    conn.commit()
    conn.close()
    notary = Notary(gw.ctx.db_path, gw.ctx.ledger_path)
    result = notary.verify_chain()
    notary.close()
    assert not result["ok"]
    _, health = get(gw.url + "/health")
    assert health["notary_chain_ok"] is False
