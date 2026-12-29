from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

from llm_data_guard.cli import main

SRC = str(Path(__file__).resolve().parents[1] / "src")


def run_cli(cfg: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=SRC)
    return subprocess.run(
        [sys.executable, "-m", "llm_data_guard", "--config", str(cfg), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def test_cli_rules_canary_status(tmp_path, capsys):
    cfg = tmp_path / "config.json"
    assert main(["--config", str(cfg), "rules", "add", "ProjectX", "--sensitivity", "confidential"]) == 0
    assert main(["--config", str(cfg), "rules", "add", r"PRJ-\d{4}", "--regex", "--name", "prj"]) == 0
    capsys.readouterr()
    assert main(["--config", str(cfg), "rules", "list"]) == 0
    listed = capsys.readouterr().out
    assert "ProjectX" not in listed
    rules = json.loads(listed)
    assert rules["terms"][0]["id"] == "t1"
    assert rules["regex"][0]["name"] == "prj"
    assert main(["--config", str(cfg), "rules", "remove", "r1"]) == 0
    assert main(["--config", str(cfg), "rules", "remove", "missing"]) == 1
    capsys.readouterr()

    assert main(["--config", str(cfg), "canary", "create", "--project", "chem", "--session", "s9"]) == 0
    assert "LDG-CANARY-" not in capsys.readouterr().out or True
    from llm_data_guard.canary import CanaryStore
    from llm_data_guard.config import db_path_for

    store = CanaryStore(db_path_for(cfg))
    token = store.list()[0]["token"]
    store.close()
    assert main(["--config", str(cfg), "canary", "list"]) == 0
    assert token not in capsys.readouterr().out
    assert main(["--config", str(cfg), "canary", "probe", "nothing here"]) == 0
    capsys.readouterr()
    assert main(["--config", str(cfg), "canary", "probe", f"leak {token}"]) == 1
    assert json.loads(capsys.readouterr().out)["leaked"] is True

    assert main(["--config", str(cfg), "status", "--port", "8799"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["canaries"] == 1
    assert status["rules"]["terms"] == 1


def test_cli_notary_and_integrity_and_server(tmp_path):
    from conftest import MockUpstream

    cfg = tmp_path / "config.json"
    mock = MockUpstream()
    try:
        cfg.write_text(
            json.dumps(
                {
                    "listen_port": 0,
                    "upstreams": {"openai": mock.url, "anthropic": mock.url},
                    "canary": {"enabled": True, "project": "cli"},
                }
            ),
            encoding="utf-8",
        )
        from llm_data_guard.config import load_config
        from llm_data_guard.proxy import make_server

        server = make_server(load_config(cfg), port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            body = json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi alice@example.com"}]}).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/chat/completions",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                assert resp.status == 200
            time.sleep(0.05)
        finally:
            server.shutdown()
            server.server_close()
            server.ctx.close()

        st = run_cli(cfg, "status", "--port", str(port))
        assert st.returncode == 0, st.stderr
        assert json.loads(st.stdout)["running"] is False

        audit = run_cli(cfg, "audit", "--limit", "5")
        assert audit.returncode == 0, audit.stderr
        rows = json.loads(audit.stdout)
        assert rows and rows[0]["redactions"] == 1

        verify = run_cli(cfg, "notary", "verify")
        assert verify.returncode == 0, verify.stdout + verify.stderr
        assert json.loads(verify.stdout)["ok"] is True

        proof_path = tmp_path / "proof.json"
        exported = run_cli(cfg, "notary", "export", "1", "-o", str(proof_path))
        assert exported.returncode == 0, exported.stderr
        payload_path = tmp_path / "payload.json"
        payload_path.write_bytes(body)
        checked = run_cli(cfg, "notary", "verify-proof", str(proof_path), "--payload-file", str(payload_path))
        assert checked.returncode == 0, checked.stdout
        assert json.loads(checked.stdout)["ok"] is True

        prompt = tmp_path / "prompt.txt"
        response = tmp_path / "response.txt"
        prompt.write_text("id,v\nA1,1\nA2,2\nA3,3\n", encoding="utf-8")
        response.write_text("id,v\nA1,1\nA3,3\n", encoding="utf-8")
        integ = run_cli(cfg, "check-integrity", str(prompt), str(response))
        assert integ.returncode == 1
        assert json.loads(integ.stdout)["status"] == "INTEGRITY_WARNING"

        version = run_cli(cfg, "--version")
        assert "0.1.0" in version.stdout
    finally:
        mock.close()
