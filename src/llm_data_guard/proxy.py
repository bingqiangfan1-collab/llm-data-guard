"""Local supervision proxy (ThreadingHTTPServer).

Pipeline for every model request::

    notarize -> classify/route -> desensitize -> canary -> forward
             -> restore -> integrity check -> audit log
"""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import threading
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .canary import CanaryStore, inject_canary, strip_canary, utc_now
from .config import SENSITIVITIES, db_path_for, is_loopback_host, ledger_path_for, max_sensitivity
from .desensitizer import Desensitizer, RedactionResult, collect_strings, redact_json, restore_json
from .integrity import STATUS_DISABLED, check_integrity, request_text, response_text
from .notary import Notary
from .router import Router, join_upstream
from .streaming import to_sse

MAX_BODY_BYTES = 64 * 1024 * 1024

# path -> (api family, upstream path, integrity check?)
ROUTES: dict[str, tuple[str, str, bool]] = {
    "/v1/chat/completions": ("openai", "/v1/chat/completions", True),
    "/chat/completions": ("openai", "/v1/chat/completions", True),
    "/v1/responses": ("responses", "/v1/responses", True),
    "/responses": ("responses", "/v1/responses", True),
    "/v1/messages": ("anthropic", "/v1/messages", True),
    "/v1/messages/count_tokens": ("anthropic", "/v1/messages/count_tokens", False),
}

CREDENTIAL_HEADERS = {"authorization", "x-api-key", "api-key"}
FORWARD_REQUEST_HEADERS = {
    "authorization",
    "x-api-key",
    "anthropic-version",
    "anthropic-beta",
    "anthropic-dangerous-direct-browser-access",
    "openai-organization",
    "openai-project",
    "openai-beta",
    "user-agent",
}
FORWARD_RESPONSE_HEADERS = {"content-type", "x-request-id", "request-id", "retry-after"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow upstream redirects (they could bypass egress checks)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def restrict_permissions(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def secure_storage_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    restrict_permissions(directory, 0o700)


def secure_storage_files(directory: Path) -> None:
    for name in ("guard.db", "guard.db-wal", "guard.db-shm", "guard.db-journal", "notary.jsonl", "config.json"):
        p = directory / name
        if p.exists():
            restrict_permissions(p, 0o600)


_AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    request_id TEXT NOT NULL,
    api TEXT,
    path TEXT,
    sensitivity TEXT,
    declared_sensitivity TEXT,
    detected_sensitivity TEXT,
    target TEXT,
    upstream_host TEXT,
    decision_reason TEXT,
    status INTEGER,
    notary_id INTEGER,
    payload_sha256 TEXT,
    redactions INTEGER,
    redaction_kinds TEXT,
    canary TEXT,
    restored INTEGER,
    integrity_status TEXT,
    integrity_detail TEXT,
    stream INTEGER
);
"""


class AuditLog:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        secure_storage_dir(self.db_path.parent)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_AUDIT_SCHEMA)
            cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(audit_log)").fetchall()}
            if "stream" not in cols:
                self._conn.execute("ALTER TABLE audit_log ADD COLUMN stream INTEGER")
            self._conn.commit()
        restrict_permissions(self.db_path, 0o600)

    def record(self, row: dict[str, Any]) -> int:
        cols = [
            "created_at",
            "request_id",
            "api",
            "path",
            "sensitivity",
            "declared_sensitivity",
            "detected_sensitivity",
            "target",
            "upstream_host",
            "decision_reason",
            "status",
            "notary_id",
            "payload_sha256",
            "redactions",
            "redaction_kinds",
            "canary",
            "restored",
            "integrity_status",
            "integrity_detail",
            "stream",
        ]
        values = [row.get(c) for c in cols]
        with self._lock:
            cur = self._conn.execute(f"INSERT INTO audit_log ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})", values)
            self._conn.commit()
            return int(cur.lastrowid)

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RulesUnavailable(RuntimeError):
    pass


class GuardContext:
    """Shared state for all request handler threads."""

    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        config_path = cfg.get("_config_path") or ""
        self.db_path = db_path_for(config_path) if config_path else Path("guard.db")
        self.ledger_path = ledger_path_for(config_path) if config_path else Path("notary.jsonl")
        secure_storage_dir(self.db_path.parent)
        self.notary = Notary(self.db_path, self.ledger_path, tsa_url=cfg.get("tsa_url") or "")
        self.canaries = CanaryStore(self.db_path)
        self.audit = AuditLog(self.db_path)
        self.router = Router(cfg)
        self._lock = threading.Lock()
        # The startup config was loaded successfully by the caller (load_config raises otherwise).
        self._last_good_cfg: dict[str, Any] | None = cfg
        self._last_mtime: float | None = None
        secure_storage_files(self.db_path.parent)

    def active_config(self) -> dict[str, Any]:
        """Return the latest readable config, keeping the last good one if the file is broken.

        Raises RulesUnavailable if no config was ever loaded successfully and the file is broken.
        """
        path = self.cfg.get("_config_path")
        if not path:
            if self._last_good_cfg is None:
                raise RulesUnavailable("no configuration loaded")
            return self._last_good_cfg
        p = Path(path)
        with self._lock:
            try:
                mtime = p.stat().st_mtime
            except OSError:
                mtime = None
            if mtime is not None and mtime != self._last_mtime:
                try:
                    from .config import load_config

                    cfg = load_config(path)
                except Exception:  # unreadable / invalid: keep last good config
                    cfg = None
                if cfg is not None:
                    self._last_good_cfg = cfg
                    self._last_mtime = mtime
                    self.router = Router({**cfg, "_config_path": str(path)})
            if self._last_good_cfg is None:
                raise RulesUnavailable("configuration is unreadable and no previous rules were loaded")
            return self._last_good_cfg

    def desensitizer(self) -> Desensitizer:
        return Desensitizer.from_config(self.active_config())

    def close(self) -> None:
        self.notary.close()
        self.canaries.close()
        self.audit.close()
        secure_storage_files(self.db_path.parent)


def _error_body(api: str, message: str, code: str) -> dict[str, Any]:
    if api == "anthropic":
        return {"type": "error", "error": {"type": code, "message": message}}
    return {"error": {"message": message, "type": code, "code": code}}


class BodyError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class GuardHandler(BaseHTTPRequestHandler):
    server_version = f"llm-data-guard/{__version__}"
    protocol_version = "HTTP/1.1"
    ctx: GuardContext

    def log_message(self, fmt: str, *args: Any) -> None:  # quieter default logging
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    # ---------------------------------------------------------------- helpers
    def _send_json(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_raw(self, status: int, data: bytes, headers: dict[str, str]) -> None:
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_sse(self, status: int, text: str, headers: dict[str, str]) -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        for k, v in headers.items():
            if k.lower() != "content-type":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _check_local_client(self) -> bool:
        """Reject browser-originated requests and DNS-rebinding Host headers."""
        if self.headers.get("Origin") is not None:
            self.close_connection = True
            self._send_json(403, _error_body("openai", "browser requests (Origin header) are not allowed", "forbidden_origin"))
            return False
        host_header = self.headers.get("Host")
        if host_header is None or not self._host_allowed(host_header):
            self.close_connection = True
            self._send_json(403, _error_body("openai", "Host header is not the local gateway", "forbidden_host"))
            return False
        return True

    def _host_allowed(self, value: str) -> bool:
        value = value.strip()
        if value.startswith("["):
            end = value.find("]")
            host = value[: end + 1] if end != -1 else value
        else:
            host = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
        host = host.lower()
        if is_loopback_host(host):
            return True
        bound = str(getattr(self.server, "bind_host", "") or "").lower()
        allowed_non_loopback = bool(getattr(self.server, "allow_non_loopback", False))
        if allowed_non_loopback:
            if bound in ("0.0.0.0", "::", ""):
                # Bound to all interfaces: accept IP literals only (names enable DNS rebinding).
                import ipaddress

                try:
                    ipaddress.ip_address(host.strip("[]"))
                    return True
                except ValueError:
                    return False
            return host.strip("[]") == bound.strip("[]")
        return False

    def _read_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            return self._read_chunked()
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            n = int(length.strip())
        except ValueError as exc:
            raise BodyError(400, "invalid Content-Length") from exc
        if n < 0:
            raise BodyError(400, "negative Content-Length")
        if n > MAX_BODY_BYTES:
            raise BodyError(413, "request body too large")
        return self.rfile.read(n)

    def _read_chunked(self) -> bytes:
        body = bytearray()
        while True:
            line = self.rfile.readline(65536)
            if not line:
                raise BodyError(400, "truncated chunked body")
            size_part = line.split(b";", 1)[0].strip()
            try:
                size = int(size_part, 16)
            except ValueError as exc:
                raise BodyError(400, "invalid chunk size") from exc
            if size < 0:
                raise BodyError(400, "invalid chunk size")
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65536)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                return bytes(body)
            if len(body) + size > MAX_BODY_BYTES:
                raise BodyError(413, "request body too large")
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise BodyError(400, "truncated chunked body")
            body += chunk
            self.rfile.read(2)

    # ---------------------------------------------------------------- routes
    def do_GET(self) -> None:  # noqa: N802
        if not self._check_local_client():
            return
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path in ("/health", "/healthz"):
            ctx = self.ctx
            chain = ctx.notary.verify_chain()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "llm-data-guard",
                    "version": __version__,
                    "notary_entries": chain["entries"],
                    "notary_chain_ok": chain["ok"],
                    "default_sensitivity": ctx.cfg.get("default_sensitivity"),
                    "local_fallback_configured": bool(ctx.cfg.get("local_fallback_url")),
                },
            )
            return
        self._send_json(404, _error_body("openai", f"unknown path {path}", "not_found"))

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_local_client():
            return
        split = urlsplit(self.path)
        path = split.path.rstrip("/") or "/"
        route = ROUTES.get(path)
        if route is None:
            self.close_connection = True
            self._send_json(404, _error_body("openai", f"unsupported path {path}", "not_found"))
            return
        api = route[0]
        try:
            raw = self._read_body()
        except BodyError as exc:
            self.close_connection = True
            self._send_json(exc.status, _error_body(api, exc.message, "invalid_request"))
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("body must be a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self._send_json(400, _error_body(api, f"invalid JSON body: {exc}", "invalid_request"))
            return
        self._handle_model_request(route, path, split.query, raw, payload)

    def do_OPTIONS(self) -> None:  # noqa: N802
        # CORS preflight from browsers is always refused.
        self.close_connection = True
        self._send_json(403, _error_body("openai", "browser requests are not allowed", "forbidden_origin"))

    # ---------------------------------------------------------------- pipeline
    def _handle_model_request(self, route: tuple[str, str, bool], path: str, query: str, raw: bytes, payload: dict[str, Any]) -> None:
        api, upstream_path, integrity_applicable = route
        ctx = self.ctx
        request_id = "ldg-" + uuid.uuid4().hex[:16]
        wants_stream = payload.get("stream") is True
        audit: dict[str, Any] = {
            "created_at": utc_now(),
            "request_id": request_id,
            "api": api,
            "path": path,
            "redactions": 0,
            "restored": 0,
            "stream": 1 if wants_stream else 0,
        }
        base_headers = {"X-LDG-Request-Id": request_id}

        # 1. Notarize the raw pre-redaction payload.
        declared = (self.headers.get("X-LDG-Sensitivity") or "").strip().lower() or None
        entry = ctx.notary.notarize(raw, meta={"request_id": request_id, "api": api, "path": path})
        audit["notary_id"] = entry["id"]
        audit["payload_sha256"] = entry["payload_sha256"]
        base_headers["X-LDG-Notary-Id"] = str(entry["id"])
        base_headers["X-LDG-Payload-SHA256"] = entry["payload_sha256"]

        # 2. Classify and route.
        try:
            active_cfg = ctx.active_config()
        except RulesUnavailable as exc:
            audit.update(status=503, decision_reason=f"fail closed: {exc}", target="blocked")
            ctx.audit.record(audit)
            self._send_json(503, _error_body(api, f"llm-data-guard fail closed: {exc}", "ldg_config_unavailable"), base_headers)
            return
        desensitizer = Desensitizer.from_config(active_cfg)
        original_text = "\n".join(collect_strings(payload))
        detected = desensitizer.classify(original_text)
        default = active_cfg.get("default_sensitivity", "internal")
        if declared is not None and declared not in SENSITIVITIES:
            declared = "confidential"  # unknown declaration fails closed
        # The header may raise the level but never lower it below the configured default.
        sensitivity = max_sensitivity(default, declared, detected)
        audit.update(declared_sensitivity=declared, detected_sensitivity=detected, sensitivity=sensitivity)
        decision = ctx.router.decide("openai" if api == "responses" else api, sensitivity)
        audit.update(target=decision.target, decision_reason=decision.reason)
        audit["upstream_host"] = decision.to_dict()["upstream_host"]
        base_headers["X-LDG-Sensitivity"] = sensitivity
        base_headers["X-LDG-Route"] = decision.target
        if not decision.allowed:
            audit["status"] = decision.status
            ctx.audit.record(audit)
            self._send_json(decision.status, _error_body(api, decision.reason, "ldg_blocked"), base_headers)
            return

        outbound = copy.deepcopy(payload)

        # 3. Desensitize (required for internal -> cloud; also applied to public if rules match).
        mapping: dict[str, str] = {}
        state = RedactionResult(text="")
        if decision.desensitize:
            outbound, state = redact_json(outbound, desensitizer)
            mapping = state.mapping if active_cfg.get("restore_placeholders", True) else {}
        audit["redactions"] = state.redaction_count
        audit["redaction_kinds"] = json.dumps(state.counts, sort_keys=True)
        base_headers["X-LDG-Redactions"] = str(state.redaction_count)

        # 4. Canary watermark (cloud routes only; local models are trusted).
        canary_token: str | None = None
        canary_cfg = active_cfg.get("canary", {})
        if canary_cfg.get("enabled", True) and decision.target != "local":
            project = self.headers.get("X-LDG-Project") or canary_cfg.get("project", "default")
            session = self.headers.get("X-LDG-Session") or "default"
            canary = ctx.canaries.get_or_create(project, session)
            canary_token = canary["token"]
            inject_canary(outbound, api, canary_token)
            ctx.canaries.mark_injected(canary_token)
            audit["canary"] = canary_token

        # Streaming clients get a synthesized SSE stream built from the full response.
        if wants_stream:
            outbound["stream"] = False

        if decision.target == "local":
            local_model = (active_cfg.get("local_fallback_model") or "").strip()
            if local_model:
                outbound["model"] = local_model

        # 5. Forward.
        url = join_upstream(decision.base_url, upstream_path)
        if query:
            url += ("&" if "?" in url else "?") + query
        headers = {k: v for k, v in self.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS}
        if decision.target == "local":
            # Never hand the client's cloud credentials to the local fallback.
            headers = {k: v for k, v in headers.items() if k.lower() not in CREDENTIAL_HEADERS}
            local_key = os.environ.get("LDG_LOCAL_FALLBACK_API_KEY", "")
            if local_key:
                if api == "anthropic":
                    headers["x-api-key"] = local_key
                else:
                    headers["Authorization"] = f"Bearer {local_key}"
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        req = urllib.request.Request(url, data=json.dumps(outbound, ensure_ascii=False).encode("utf-8"), headers=headers, method="POST")
        timeout = float(active_cfg.get("upstream_timeout_seconds", 300))
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                resp_raw = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            resp_raw = exc.read()
            if 300 <= status < 400:
                audit.update(status=502, decision_reason=f"upstream redirect {status} refused")
                ctx.audit.record(audit)
                self._send_json(
                    502,
                    _error_body(api, f"upstream returned redirect {status}; redirects are not followed", "upstream_redirect"),
                    base_headers,
                )
                return
        except (urllib.error.URLError, OSError) as exc:
            audit.update(status=502, decision_reason=f"upstream unreachable: {exc.__class__.__name__}")
            ctx.audit.record(audit)
            self._send_json(502, _error_body(api, f"upstream unreachable: {exc}", "upstream_error"), base_headers)
            return

        out_headers = {k: v for k, v in resp_headers.items() if k in FORWARD_RESPONSE_HEADERS - {"content-type"}}
        out_headers.update(base_headers)

        try:
            resp_json = json.loads(resp_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            resp_json = None

        if resp_json is None:
            audit.update(status=status, integrity_status=STATUS_DISABLED)
            ctx.audit.record(audit)
            if wants_stream:
                self._send_json(502, _error_body(api, "upstream returned a non-JSON response", "upstream_error"), out_headers)
                return
            out_headers.setdefault("Content-Type", "application/octet-stream")
            self._send_raw(status, resp_raw, out_headers)
            return

        # 6. Restore placeholders and strip canary markers.
        if mapping:
            before = json.dumps(resp_json, ensure_ascii=False)
            resp_json = restore_json(resp_json, mapping)
            audit["restored"] = sum(before.count(tok) for tok in mapping)
        known_tokens = [c["token"] for c in ctx.canaries.list()] if canary_token else []
        resp_json = strip_canary(resp_json, known_tokens)

        # 7. Integrity check (compare original request with restored response).
        strict = (self.headers.get("X-LDG-Integrity") or "").strip().lower() == "strict"
        if integrity_applicable and active_cfg.get("integrity", {}).get("enabled", True) and 200 <= status < 300:
            report = check_integrity(request_text(payload), response_text(resp_json), strict=strict)
        else:
            report = check_integrity("", "", enabled=False)
        audit["integrity_status"] = report.status
        detail = report.to_dict()
        # Do not persist original record identifiers in the audit log.
        detail["missing_id_count"] = len(detail.pop("missing_ids", []) or [])
        audit["integrity_detail"] = json.dumps(detail, ensure_ascii=False)
        out_headers["X-LDG-Integrity-Status"] = report.status

        # 8. Audit log.
        audit["status"] = status
        ctx.audit.record(audit)
        if wants_stream and 200 <= status < 300 and isinstance(resp_json, dict):
            self._send_sse(status, to_sse(api, resp_json), out_headers)
            return
        self._send_json(status, resp_json, out_headers)


class GuardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], ctx: GuardContext, verbose: bool = False, allow_non_loopback: bool = False):
        handler = type("BoundGuardHandler", (GuardHandler,), {"ctx": ctx})
        super().__init__(address, handler)
        self.ctx = ctx
        self.verbose = verbose
        self.bind_host = address[0]
        self.allow_non_loopback = allow_non_loopback


class ListenHostError(ValueError):
    pass


def make_server(
    cfg: dict[str, Any],
    host: str | None = None,
    port: int | None = None,
    verbose: bool = False,
    allow_non_loopback: bool = False,
) -> GuardServer:
    bind_host = host or cfg.get("listen_host", "127.0.0.1")
    bind_port = cfg.get("listen_port", 8787) if port is None else port
    opt_in = allow_non_loopback or bool(cfg.get("allow_non_loopback", False))
    if not is_loopback_host(bind_host) and not opt_in:
        raise ListenHostError(
            f"refusing to listen on non-loopback host {bind_host!r}; pass --allow-non-loopback or set "
            '"allow_non_loopback": true to override'
        )
    return GuardServer((bind_host, int(bind_port)), GuardContext(cfg), verbose=verbose, allow_non_loopback=opt_in)


__all__ = ["GuardServer", "GuardContext", "AuditLog", "make_server", "ListenHostError"]
