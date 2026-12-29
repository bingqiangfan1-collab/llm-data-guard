"""Trackable canary watermarks (LDG-CANARY-...) stored in local SQLite."""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CANARY_RE = re.compile(r"LDG-CANARY-(?:[A-Za-z0-9]+-)*[0-9A-F]{16,32}")
CANARY_MARKER_RE = re.compile(r"\s*\[ldg-trace\s+LDG-CANARY-(?:[A-Za-z0-9]+-)*[0-9A-F]{16,32}\]")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS canaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL UNIQUE,
    project TEXT NOT NULL,
    session TEXT NOT NULL,
    created_at TEXT NOT NULL,
    injections INTEGER NOT NULL DEFAULT 0
);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _restrict(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


class CanaryStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        _restrict(self.db_path.parent, 0o700)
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

    def create(self, project: str = "default", session: str | None = None) -> dict[str, Any]:
        session = session or secrets.token_hex(4)
        token = f"LDG-CANARY-{secrets.token_hex(16).upper()}"
        created = utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO canaries (token, project, session, created_at) VALUES (?, ?, ?, ?)",
                (token, project, session, created),
            )
            self._conn.commit()
        return {"token": token, "project": project, "session": session, "created_at": created, "injections": 0}

    def get_or_create(self, project: str = "default", session: str = "default") -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM canaries WHERE project = ? AND session = ? ORDER BY id DESC LIMIT 1",
                (project, session),
            ).fetchone()
        if row:
            return dict(row)
        return self.create(project, session)

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM canaries ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def mark_injected(self, token: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE canaries SET injections = injections + 1 WHERE token = ?", (token,))
            self._conn.commit()

    def probe(self, text: str) -> list[dict[str, Any]]:
        """Return known canaries that appear in `text` (e.g. a leaked document or log)."""
        candidates = set(CANARY_RE.findall(text or ""))
        if not candidates:
            return []
        hits = []
        with self._lock:
            for token in sorted(candidates):
                row = self._conn.execute("SELECT * FROM canaries WHERE token = ?", (token,)).fetchone()
                if row:
                    hits.append(dict(row))
        return hits


def inject_canary(payload: dict[str, Any], api: str, token: str) -> dict[str, Any]:
    """Add a decoy marker to the outbound request without changing user content semantics.

    OpenAI: appended to the first system message, or a new system message is prepended.
    Anthropic: appended to the top-level `system` field.
    """
    marker = f"[ldg-trace {token}]"
    if api == "responses":
        instructions = payload.get("instructions")
        if isinstance(instructions, str) and instructions:
            payload["instructions"] = f"{instructions}\n\n{marker}"
        elif instructions is None or instructions == "":
            payload["instructions"] = marker
        return payload

    if api == "anthropic":
        system = payload.get("system")
        if system is None:
            payload["system"] = marker
        elif isinstance(system, str):
            payload["system"] = f"{system}\n\n{marker}" if system else marker
        elif isinstance(system, list):
            system.append({"type": "text", "text": marker})
        return payload

    messages = payload.get("messages")
    if not isinstance(messages, list):
        return payload
    for msg in messages:
        if isinstance(msg, dict) and msg.get("role") == "system":
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = f"{content}\n\n{marker}" if content else marker
                return payload
            if isinstance(content, list):
                content.append({"type": "text", "text": marker})
                return payload
    messages.insert(0, {"role": "system", "content": marker})
    return payload


def strip_canary(obj: Any, tokens: list[str] | None = None) -> Any:
    """Remove canary markers (and bare known tokens) from a response before returning it."""
    known = [t for t in (tokens or []) if t]

    def clean(text: str) -> str:
        if "LDG-CANARY-" not in text and "ldg-trace" not in text:
            return text
        text = CANARY_MARKER_RE.sub("", text)
        for tok in known:
            text = text.replace(tok, "")
        return text

    def walk(node: Any) -> Any:
        if isinstance(node, str):
            return clean(node)
        if isinstance(node, list):
            return [walk(x) for x in node]
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        return node

    return walk(obj)
