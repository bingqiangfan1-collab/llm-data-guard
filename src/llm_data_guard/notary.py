"""Tamper-evident append-only hash-chain notarization ledger (SQLite + JSONL).

Each entry commits to the SHA-256 of the raw pre-redaction request payload and
to the previous entry's hash::

    entry_hash = SHA256(prev_hash | payload_sha256 | created_at | meta_json)

Editing, deleting or reordering any historical entry breaks every later link,
which `verify_chain()` detects. The JSONL mirror lets the ledger be inspected
or copied without SQLite.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .canary import utc_now

GENESIS_HASH = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS notary_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload_bytes INTEGER NOT NULL,
    meta_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    tsa_url TEXT,
    tsa_status TEXT,
    tsa_token_b64 TEXT
);
"""


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(prev_hash: str, payload_sha256: str, created_at: str, meta_json: str) -> str:
    return sha256_hex("|".join([prev_hash, payload_sha256, created_at, meta_json]))


# --------------------------------------------------------------------------
# Minimal RFC 3161 client (optional). Builds a TimeStampReq in DER and posts it.
# The returned TimeStampResp is stored as-is; validating the TSA signature
# requires the TSA certificate and is left to an external tool such as
# `openssl ts -verify`.
# --------------------------------------------------------------------------

_SHA256_ALG_ID = bytes.fromhex("300d06096086480165030402010500")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    length = max(1, (value.bit_length() + 8) // 8)
    return _der(0x02, value.to_bytes(length, "big"))


def build_timestamp_request(digest: bytes, nonce: int | None = None, cert_req: bool = True) -> bytes:
    if len(digest) != 32:
        raise ValueError("SHA-256 digest must be 32 bytes")
    imprint = _der(0x30, _SHA256_ALG_ID + _der(0x04, digest))
    body = _der_int(1) + imprint
    if nonce is not None:
        body += _der_int(nonce)
    if cert_req:
        body += _der(0x01, b"\xff")
    return _der(0x30, body)


def _read_der_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    n = first & 0x7F
    return int.from_bytes(data[pos : pos + n], "big"), pos + n


def parse_timestamp_status(resp: bytes) -> int:
    """Return PKIStatus from a TimeStampResp (0 = granted, 1 = grantedWithMods)."""
    if not resp or resp[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    _, pos = _read_der_len(resp, 1)
    if resp[pos] != 0x30:
        raise ValueError("missing PKIStatusInfo")
    _, pos = _read_der_len(resp, pos + 1)
    if resp[pos] != 0x02:
        raise ValueError("missing PKIStatus")
    ln, pos = _read_der_len(resp, pos + 1)
    return int.from_bytes(resp[pos : pos + ln], "big")


def request_timestamp(tsa_url: str, digest_hex: str, timeout: float = 10.0) -> dict[str, Any]:
    """Ask an RFC 3161 TSA to timestamp `digest_hex`. Never raises; reports status."""
    req = build_timestamp_request(bytes.fromhex(digest_hex), nonce=secrets.randbits(63))
    request = urllib.request.Request(
        tsa_url,
        data=req,
        method="POST",
        headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310 - user configured URL
            body = resp.read()
        status = parse_timestamp_status(body)
        return {
            "tsa_url": tsa_url,
            "tsa_status": "granted" if status in (0, 1) else f"rejected:{status}",
            "tsa_token_b64": base64.b64encode(body).decode("ascii"),
        }
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"tsa_url": tsa_url, "tsa_status": f"error:{exc.__class__.__name__}", "tsa_token_b64": None}


def _restrict(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


class Notary:
    def __init__(self, db_path: str | Path, ledger_path: str | Path | None = None, tsa_url: str = ""):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        _restrict(self.db_path.parent, 0o700)
        self.ledger_path = Path(ledger_path) if ledger_path else self.db_path.parent / "notary.jsonl"
        self.tsa_url = tsa_url or ""
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
        _restrict(self.db_path, 0o600)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def notarize(self, payload: bytes | str, meta: dict[str, Any] | None = None, use_tsa: bool = True) -> dict[str, Any]:
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        payload_sha = sha256_hex(raw)
        meta_json = canonical_json(meta or {})
        created_at = utc_now()
        with self._lock:
            row = self._conn.execute("SELECT entry_hash FROM notary_entries ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else GENESIS_HASH
            entry_hash = compute_entry_hash(prev_hash, payload_sha, created_at, meta_json)
            cur = self._conn.execute(
                "INSERT INTO notary_entries (created_at, payload_sha256, payload_bytes, meta_json, prev_hash,"
                " entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
                (created_at, payload_sha, len(raw), meta_json, prev_hash, entry_hash),
            )
            entry_id = int(cur.lastrowid)
            self._conn.commit()
            entry = {
                "id": entry_id,
                "created_at": created_at,
                "payload_sha256": payload_sha,
                "payload_bytes": len(raw),
                "meta": json.loads(meta_json),
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
            self._append_jsonl(entry)
        if use_tsa and self.tsa_url:
            tsa = request_timestamp(self.tsa_url, entry_hash)
            with self._lock:
                self._conn.execute(
                    "UPDATE notary_entries SET tsa_url = ?, tsa_status = ?, tsa_token_b64 = ? WHERE id = ?",
                    (tsa["tsa_url"], tsa["tsa_status"], tsa["tsa_token_b64"], entry_id),
                )
                self._conn.commit()
            entry.update(tsa)
        return entry

    def _append_jsonl(self, entry: dict[str, Any]) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        _restrict(self.ledger_path.parent, 0o700)
        with open(self.ledger_path, "a", encoding="utf-8") as fh:
            fh.write(canonical_json(entry) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        _restrict(self.ledger_path, 0o600)

    def _rows(self) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute("SELECT * FROM notary_entries ORDER BY id").fetchall()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "payload_sha256": row["payload_sha256"],
            "payload_bytes": row["payload_bytes"],
            "meta": json.loads(row["meta_json"]),
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
            "tsa_url": row["tsa_url"],
            "tsa_status": row["tsa_status"],
            "tsa_token_b64": row["tsa_token_b64"],
        }

    def entries(self) -> list[dict[str, Any]]:
        return [self._row_to_entry(r) for r in self._rows()]

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM notary_entries").fetchone()[0])

    def verify_chain(self, check_jsonl: bool = True) -> dict[str, Any]:
        """Recompute every link. Returns {ok, entries, errors:[...]}."""
        errors: list[str] = []
        prev = GENESIS_HASH
        expected_id = 1
        rows = self._rows()
        for row in rows:
            if row["id"] != expected_id:
                errors.append(f"entry id gap: expected {expected_id}, found {row['id']}")
            expected_id = row["id"] + 1
            if row["prev_hash"] != prev:
                errors.append(f"entry {row['id']}: prev_hash does not match previous entry_hash")
            recomputed = compute_entry_hash(row["prev_hash"], row["payload_sha256"], row["created_at"], row["meta_json"])
            if recomputed != row["entry_hash"]:
                errors.append(f"entry {row['id']}: entry_hash mismatch (content modified)")
            prev = row["entry_hash"]
        if check_jsonl:
            errors.extend(self._verify_jsonl(rows))
        return {"ok": not errors, "entries": len(rows), "head": prev, "errors": errors}

    def _verify_jsonl(self, rows: list[sqlite3.Row]) -> list[str]:
        if not self.ledger_path.exists():
            return ["jsonl ledger missing"] if rows else []
        errors: list[str] = []
        lines = [ln for ln in self.ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if len(lines) != len(rows):
            errors.append(f"jsonl ledger has {len(lines)} entries, sqlite has {len(rows)}")
        for line, row in zip(lines, rows, strict=False):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                errors.append("jsonl ledger contains invalid JSON")
                continue
            if obj.get("id") != row["id"] or obj.get("entry_hash") != row["entry_hash"]:
                errors.append(f"jsonl ledger diverges from sqlite at entry {row['id']}")
        return errors

    def export_proof(self, entry_id: int) -> dict[str, Any]:
        """Standalone proof bundle: the entry, its hash-chain links and the chain head."""
        rows = self._rows()
        target = None
        for row in rows:
            if row["id"] == entry_id:
                target = row
                break
        if target is None:
            raise KeyError(f"notary entry {entry_id} not found")
        entry = self._row_to_entry(target)
        links = [{"id": r["id"], "prev_hash": r["prev_hash"], "entry_hash": r["entry_hash"]} for r in rows if r["id"] > entry_id]
        bundle = {
            "format": "llm-data-guard-proof/v1",
            "hash_algorithm": "sha256",
            "entry_hash_formula": "sha256(prev_hash|payload_sha256|created_at|canonical_json(meta))",
            "entry": {k: entry[k] for k in ("id", "created_at", "payload_sha256", "payload_bytes", "meta", "prev_hash", "entry_hash")},
            "meta_json": target["meta_json"],
            "successor_links": links,
            "chain_head": rows[-1]["entry_hash"] if rows else GENESIS_HASH,
            "chain_length": len(rows),
            "timestamp_authority": {
                "url": entry["tsa_url"],
                "status": entry["tsa_status"],
                "response_b64": entry["tsa_token_b64"],
            },
            "exported_at": utc_now(),
        }
        return bundle


def verify_proof(bundle: dict[str, Any], payload: bytes | str | None = None) -> dict[str, Any]:
    """Verify an exported proof bundle offline.

    Checks the entry's own hash, that successor links chain forward from it to
    the recorded chain head, and optionally that `payload` matches the stored
    pre-redaction SHA-256.
    """
    errors: list[str] = []
    entry = bundle.get("entry", {})
    meta_json = bundle.get("meta_json")
    if meta_json is None:
        meta_json = canonical_json(entry.get("meta", {}))
    elif canonical_json(json.loads(meta_json)) != canonical_json(entry.get("meta", {})):
        errors.append("meta_json does not match entry meta")
    recomputed = compute_entry_hash(entry.get("prev_hash", ""), entry.get("payload_sha256", ""), entry.get("created_at", ""), meta_json)
    if recomputed != entry.get("entry_hash"):
        errors.append("entry_hash does not match entry contents")
    head = entry.get("entry_hash")
    for link in bundle.get("successor_links", []):
        if link.get("prev_hash") != head:
            errors.append(f"successor link {link.get('id')} is not chained to previous hash")
        head = link.get("entry_hash")
    if head != bundle.get("chain_head"):
        errors.append("chain_head does not match the end of successor links")
    if payload is not None and sha256_hex(payload) != entry.get("payload_sha256"):
        errors.append("payload does not match notarized payload_sha256")
    return {"ok": not errors, "errors": errors}
