from __future__ import annotations

import json
import sqlite3

import pytest

from llm_data_guard.canary import CanaryStore, inject_canary
from llm_data_guard.config import egress_allowed, load_config, save_config
from llm_data_guard.desensitizer import Desensitizer, redact_json, restore_json
from llm_data_guard.integrity import check_integrity
from llm_data_guard.notary import (
    Notary,
    build_timestamp_request,
    parse_timestamp_status,
    sha256_hex,
    verify_proof,
)
from llm_data_guard.router import Router, join_upstream


def test_config_roundtrip_and_defaults(tmp_path):
    path = tmp_path / "config.json"
    cfg = load_config(path, create=True)
    assert path.exists()
    assert cfg["listen_port"] == 8787
    assert cfg["default_sensitivity"] == "internal"
    cfg["rules"]["terms"].append({"value": "ProjectX", "sensitivity": "confidential"})
    save_config(cfg, path)
    again = load_config(path)
    assert again["rules"]["terms"][0]["value"] == "ProjectX"
    assert again["upstreams"]["anthropic"] == "https://api.anthropic.com"


def test_egress_allowlist(tmp_path):
    cfg = load_config(tmp_path / "c.json")
    assert egress_allowed(cfg, "https://api.openai.com/v1")
    assert egress_allowed(cfg, "http://127.0.0.1:11434")
    assert not egress_allowed(cfg, "https://evil.example.com")
    cfg["local_fallback_url"] = "http://10.0.0.8:8000"
    assert egress_allowed(cfg, "http://10.0.0.8:8000/v1")


def test_desensitizer_builtin_patterns_and_restore():
    d = Desensitizer()
    text = "mail alice@example.com phone 13812345678 ip 10.1.2.3 key sk-abcdefghijklmnopqrstuvwxyz0123 again alice@example.com"
    res = d.redact(text)
    for secret in ("alice@example.com", "13812345678", "10.1.2.3", "sk-abcdefghijklmnopqrstuvwxyz0123"):
        assert secret not in res.text
    assert res.text.count(next(k for k, v in res.mapping.items() if v == "alice@example.com")) == 2
    assert res.sensitivity == "confidential"
    assert restore_json(res.text, res.mapping) == text
    # deterministic
    assert d.redact(text).text == res.text


def test_desensitizer_custom_terms_regex_and_json():
    d = Desensitizer(
        terms=[{"value": "催化剂配方A", "sensitivity": "confidential"}],
        regex_rules=[{"value": r"PRJ-\d{4}", "sensitivity": "internal", "name": "project_code"}],
    )
    payload = {
        "model": "m",
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": [{"type": "text", "text": "催化剂配方A 与 PRJ-0042"}]},
        ],
    }
    red, state = redact_json(payload, d)
    dumped = json.dumps(red, ensure_ascii=False)
    assert "催化剂配方A" not in dumped and "PRJ-0042" not in dumped
    assert "__LDG_001__" in dumped
    assert state.sensitivity == "confidential"
    assert restore_json(red, state.mapping) == payload
    assert d.classify("nothing sensitive") == "public"


def test_canary_create_inject_probe(tmp_path):
    store = CanaryStore(tmp_path / "guard.db")
    c = store.create("alpha", "s1")
    assert c["token"].startswith("LDG-CANARY-") and "alpha" not in c["token"] and len(c["token"]) == len("LDG-CANARY-") + 32
    same = store.get_or_create("alpha", "s1")
    assert same["token"] == c["token"]
    body = {"messages": [{"role": "user", "content": "hi"}]}
    inject_canary(body, "openai", c["token"])
    assert body["messages"][0]["role"] == "system"
    assert c["token"] in body["messages"][0]["content"]
    anth = {"messages": [{"role": "user", "content": "hi"}], "system": "sys"}
    inject_canary(anth, "anthropic", c["token"])
    assert anth["system"].startswith("sys") and c["token"] in anth["system"]
    hits = store.probe(f"leaked log contains {c['token']} here")
    assert [h["token"] for h in hits] == [c["token"]]
    assert store.probe("LDG-CANARY-other-x-0123456789ABCDEF nothing") == []
    assert len(store.list()) == 1
    store.close()


def test_notary_chain_and_tamper_detection(tmp_path):
    db = tmp_path / "guard.db"
    n = Notary(db, tmp_path / "notary.jsonl")
    e1 = n.notarize(b'{"a":1}', {"request_id": "r1"})
    n.notarize(b'{"a":2}', {"request_id": "r2"})
    e3 = n.notarize('{"a":3}', {"request_id": "r3"})
    assert e1["payload_sha256"] == sha256_hex(b'{"a":1}')
    assert e1["prev_hash"] == "0" * 64
    assert n.verify_chain()["ok"]
    proof = n.export_proof(e1["id"])
    assert verify_proof(proof, b'{"a":1}')["ok"]
    assert not verify_proof(proof, b'{"a":9}')["ok"]
    assert len(proof["successor_links"]) == 2
    n.close()

    conn = sqlite3.connect(db)
    conn.execute("UPDATE notary_entries SET payload_sha256 = ? WHERE id = 2", ("f" * 64,))
    conn.commit()
    conn.close()
    n = Notary(db, tmp_path / "notary.jsonl")
    result = n.verify_chain()
    assert not result["ok"]
    assert any("entry 2" in e for e in result["errors"])
    n.close()
    assert e3["id"] == 3


def test_notary_detects_deleted_entry_and_jsonl_edit(tmp_path):
    db = tmp_path / "guard.db"
    ledger = tmp_path / "notary.jsonl"
    n = Notary(db, ledger)
    for i in range(3):
        n.notarize(f"payload-{i}")
    n.close()
    conn = sqlite3.connect(db)
    conn.execute("DELETE FROM notary_entries WHERE id = 2")
    conn.commit()
    conn.close()
    n = Notary(db, ledger)
    assert not n.verify_chain()["ok"]
    n.close()


def test_rfc3161_request_encoding():
    req = build_timestamp_request(bytes(range(32)), nonce=12345)
    assert req[0] == 0x30
    assert bytes(range(32)) in req
    # TimeStampResp: SEQUENCE { SEQUENCE { INTEGER 0 } }
    granted = bytes.fromhex("30053003020100")
    assert parse_timestamp_status(granted) == 0
    with pytest.raises(ValueError):
        build_timestamp_request(b"short")


def test_router_policies(tmp_path):
    cfg = load_config(tmp_path / "c.json")
    router = Router(cfg)
    d = router.decide("openai", "confidential")
    assert not d.allowed and d.status == 403
    cfg["local_fallback_url"] = "http://127.0.0.1:11434"
    d = Router(cfg).decide("openai", "confidential")
    assert d.allowed and d.target == "local" and not d.desensitize
    d = router.decide("anthropic", "internal")
    assert d.allowed and d.target == "cloud" and d.desensitize
    d = router.decide("openai", "public")
    assert d.allowed and not d.desensitize
    cfg["upstreams"]["openai"] = "https://not-allowed.example"
    d = Router(cfg).decide("openai", "internal")
    assert not d.allowed and d.status == 403
    assert join_upstream("http://127.0.0.1:11434/v1", "/v1/chat/completions") == "http://127.0.0.1:11434/v1/chat/completions"
    assert join_upstream("https://api.openai.com", "/v1/chat/completions") == "https://api.openai.com/v1/chat/completions"


def test_integrity_rows_ids_and_fasta():
    prompt = "请原样整理:\nid,name,value\nR001,a,1\nR002,b,2\nR003,c,3\nR004,d,4"
    ok = check_integrity(prompt, "id,name,value\nR001,a,1\nR002,b,2\nR003,c,3\nR004,d,4")
    assert ok.status == "OK"
    bad = check_integrity(prompt, "id,name,value\nR001,a,1\nR002,b,2\nR004,d,4")
    assert bad.status == "INTEGRITY_WARNING"
    assert "R003" in bad.missing_ids

    records = json.dumps([{"id": 1, "v": "a"}, {"id": 2, "v": "b"}, {"id": 3, "v": "c"}])
    dropped = json.dumps([{"id": 1, "v": "a"}, {"id": 2, "v": "b"}])
    assert check_integrity("records: " + records, dropped).status == "INTEGRITY_WARNING"
    assert check_integrity("records: " + records, records).status == "OK"

    fasta = ">seq1 desc\nACGTACGT\n>seq2\nTTTTAAAA\n>seq3\nGGGGCCCC"
    assert check_integrity(fasta, ">seq1\nACGT\n>seq3\nGGGG").status == "INTEGRITY_WARNING"
    assert check_integrity(fasta, fasta).status == "OK"

    table = "| id | v |\n|---|---|\n| A1 | x |\n| A2 | y |\n| A3 | z |"
    assert check_integrity(table, "| id | v |\n|---|---|\n| A1 | x |\n| A3 | z |").status == "INTEGRITY_WARNING"

    assert check_integrity("hello, how are you?", "fine").status == "NOT_APPLICABLE"
    assert check_integrity(prompt, "x", enabled=False).status == "DISABLED"
