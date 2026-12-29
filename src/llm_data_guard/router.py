"""Sensitivity-based routing and egress allowlist enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .config import SENSITIVITIES, egress_allowed, host_of, transport_allowed


@dataclass
class RouteDecision:
    allowed: bool
    target: str  # "cloud" | "local" | "blocked"
    base_url: str
    sensitivity: str
    desensitize: bool
    status: int = 200
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "target": self.target,
            "upstream_host": host_of(self.base_url) if self.base_url else "",
            "sensitivity": self.sensitivity,
            "desensitize": self.desensitize,
            "status": self.status,
            "reason": self.reason,
        }


def join_upstream(base_url: str, path: str) -> str:
    """Join an upstream base URL with the request path.

    If the base already ends with `/v1` and the path starts with `/v1/`, the
    duplicate prefix is removed (so `http://host:11434/v1` works for Ollama).
    """
    base = base_url.rstrip("/")
    if base.endswith("/v1") and path.startswith("/v1/"):
        path = path[3:]
    return base + path


class Router:
    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg

    def decide(self, api: str, sensitivity: str) -> RouteDecision:
        if sensitivity not in SENSITIVITIES:
            sensitivity = "confidential"  # unknown labels fail closed
        if sensitivity == "confidential":
            local = (self.cfg.get("local_fallback_url") or "").strip()
            if not local:
                return RouteDecision(
                    False,
                    "blocked",
                    "",
                    sensitivity,
                    False,
                    403,
                    "confidential request blocked: no local_fallback_url configured (fail closed)",
                )
            if not transport_allowed(local):
                return RouteDecision(
                    False,
                    "blocked",
                    local,
                    sensitivity,
                    False,
                    403,
                    "local endpoint must use https unless it is loopback or a private IP",
                )
            if not egress_allowed(self.cfg, local):
                return RouteDecision(
                    False,
                    "blocked",
                    local,
                    sensitivity,
                    False,
                    403,
                    f"local endpoint host {host_of(local)!r} is not in egress allowlist",
                )
            # Local model is trusted with the content; redaction is not required.
            return RouteDecision(True, "local", local, sensitivity, False, 200, "routed to local endpoint")

        upstream = (self.cfg.get("upstreams", {}).get(api) or "").strip()
        if not upstream:
            return RouteDecision(False, "blocked", "", sensitivity, False, 502, f"no upstream configured for {api}")
        if not transport_allowed(upstream):
            return RouteDecision(
                False,
                "blocked",
                upstream,
                sensitivity,
                False,
                403,
                f"upstream {host_of(upstream)!r} must use https unless it is loopback or a private IP",
            )
        if not egress_allowed(self.cfg, upstream):
            return RouteDecision(
                False,
                "blocked",
                upstream,
                sensitivity,
                False,
                403,
                f"upstream host {host_of(upstream)!r} is not in egress allowlist",
            )
        if sensitivity == "internal":
            return RouteDecision(True, "cloud", upstream, sensitivity, True, 200, "desensitized before cloud egress")
        return RouteDecision(True, "cloud", upstream, sensitivity, False, 200, "public pass-through with audit")
