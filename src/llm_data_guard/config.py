"""JSON configuration loader/saver for llm-data-guard."""

from __future__ import annotations

import copy
import ipaddress
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SENSITIVITIES = ("public", "internal", "confidential")
SENSITIVITY_RANK = {name: i for i, name in enumerate(SENSITIVITIES)}

DEFAULT_CONFIG: dict[str, Any] = {
    "listen_host": "127.0.0.1",
    "listen_port": 8787,
    "upstreams": {
        "openai": "https://api.openai.com",
        "anthropic": "https://api.anthropic.com",
    },
    # Local / intranet model endpoint (Ollama, vLLM, LM Studio ...). Empty = none.
    "local_fallback_url": "",
    # Optional model name substituted into requests routed to the local fallback.
    "local_fallback_model": "",
    # Allow binding to a non-loopback address (off by default; the gateway has no client auth).
    "allow_non_loopback": False,
    # Hosts the gateway may forward traffic to. Loopback hosts are always allowed.
    "egress_allowlist": ["api.openai.com", "api.anthropic.com"],
    # Sensitivity assumed when the client sends no X-LDG-Sensitivity header.
    "default_sensitivity": "internal",
    "restore_placeholders": True,
    "canary": {
        "enabled": True,
        "project": "default",
    },
    "integrity": {
        "enabled": True,
    },
    # Optional RFC 3161 timestamp authority URL. Empty = disabled.
    "tsa_url": "",
    "upstream_timeout_seconds": 300,
    "rules": {
        "terms": [],
        "regex": [],
    },
}


class ConfigError(ValueError):
    pass


def default_home() -> Path:
    env = os.environ.get("LDG_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".llm-data-guard"


def default_config_path() -> Path:
    return default_home() / "config.json"


def db_path_for(config_path: str | os.PathLike[str]) -> Path:
    return Path(config_path).expanduser().resolve().parent / "guard.db"


def ledger_path_for(config_path: str | os.PathLike[str]) -> Path:
    return Path(config_path).expanduser().resolve().parent / "notary.jsonl"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def validate_config(cfg: dict[str, Any]) -> None:
    if cfg.get("default_sensitivity") not in SENSITIVITIES:
        raise ConfigError(f"default_sensitivity must be one of {SENSITIVITIES}")
    port = cfg.get("listen_port")
    if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
        raise ConfigError("listen_port must be an integer between 0 and 65535")
    for name, url in cfg.get("upstreams", {}).items():
        if url and not urlsplit(str(url)).hostname:
            raise ConfigError(f"upstreams.{name} is not a valid URL: {url!r}")
    local = cfg.get("local_fallback_url") or ""
    if local and not urlsplit(local).hostname:
        raise ConfigError(f"local_fallback_url is not a valid URL: {local!r}")
    if not isinstance(cfg.get("allow_non_loopback", False), bool):
        raise ConfigError("allow_non_loopback must be a boolean")
    rules = cfg.get("rules", {})
    for section in ("terms", "regex"):
        for rule in rules.get(section, []):
            if not isinstance(rule, dict) or not rule.get("value"):
                raise ConfigError(f"rules.{section} entries need a non-empty 'value'")
            if rule.get("sensitivity", "internal") not in SENSITIVITIES:
                raise ConfigError(f"rule sensitivity must be one of {SENSITIVITIES}")


def load_config(path: str | os.PathLike[str] | None = None, create: bool = False) -> dict[str, Any]:
    """Load config merged over defaults. Creates a default file when `create` is set."""
    cfg_path = Path(path).expanduser() if path else default_config_path()
    if not cfg_path.exists():
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        if create:
            save_config(cfg, cfg_path)
    else:
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {cfg_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"{cfg_path} must contain a JSON object")
        cfg = _deep_merge(DEFAULT_CONFIG, raw)
    validate_config(cfg)
    cfg["_config_path"] = str(cfg_path)
    return cfg


def save_config(cfg: dict[str, Any], path: str | os.PathLike[str] | None = None) -> Path:
    cfg_path = Path(path).expanduser() if path else Path(cfg.get("_config_path") or default_config_path()).expanduser()
    clean = {k: v for k, v in cfg.items() if not k.startswith("_")}
    validate_config(_deep_merge(DEFAULT_CONFIG, clean))
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, cfg_path)
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass
    return cfg_path


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def is_loopback_host(host: str) -> bool:
    """True only for localhost and IP literals in the loopback ranges (127.0.0.0/8, ::1)."""
    host = (host or "").lower().strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def is_private_host(host: str) -> bool:
    """True for loopback, RFC 1918 / unique-local / link-local IP literals."""
    if is_loopback_host(host):
        return True
    host = (host or "").lower().strip("[]")
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_private or ip.is_link_local


def transport_allowed(url: str) -> bool:
    """Plain HTTP is only acceptable for loopback or private-network IP upstreams."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    return is_private_host(parts.hostname or "")


def egress_allowed(cfg: dict[str, Any], url: str) -> bool:
    """Return True if the gateway may send traffic to `url`.

    Loopback is always allowed. The configured local fallback host is allowed
    (it is meant to be a trusted local/intranet model). Everything else must be
    listed in `egress_allowlist`.
    """
    host = host_of(url)
    if not host:
        return False
    if is_loopback_host(host):
        return True
    allowed = {str(h).lower() for h in cfg.get("egress_allowlist", [])}
    local = cfg.get("local_fallback_url") or ""
    if local:
        allowed.add(host_of(local))
    return host in allowed


def max_sensitivity(*levels: str | None) -> str:
    best = "public"
    for level in levels:
        if level in SENSITIVITY_RANK and SENSITIVITY_RANK[level] > SENSITIVITY_RANK[best]:
            best = level
    return best
