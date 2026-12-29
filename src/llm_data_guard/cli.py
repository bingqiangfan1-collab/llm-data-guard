"""Command line interface: `llm-data-guard` and `ldg`."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .canary import CanaryStore
from .config import (
    SENSITIVITIES,
    ConfigError,
    db_path_for,
    default_config_path,
    ledger_path_for,
    load_config,
    save_config,
)
from .integrity import check_integrity
from .notary import Notary, verify_proof


def mask_value(value: Any) -> str:
    """Mask a secret for display: keep at most the first character and the length."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    if len(text) <= 4:
        return "*" * len(text)
    return text[0] + "***" + f"(len={len(text)})"


def _reveal_allowed(args: argparse.Namespace) -> bool:
    if not getattr(args, "reveal", False):
        return False
    if not sys.stdout.isatty():
        print(
            "warning: --reveal output is not a terminal; secrets may be captured by an agent or log",
            file=sys.stderr,
        )
    return True


def _print(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _paths(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    cfg_path = Path(args.config).expanduser() if args.config else default_config_path()
    return cfg_path, db_path_for(cfg_path), ledger_path_for(cfg_path)


def cmd_start(args: argparse.Namespace) -> int:
    from .proxy import make_server

    cfg = load_config(args.config, create=True)
    from .proxy import ListenHostError

    try:
        server = make_server(cfg, host=args.host, port=args.port, verbose=not args.quiet, allow_non_loopback=args.allow_non_loopback)
    except ListenHostError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    host, port = server.server_address[:2]
    print(f"llm-data-guard {__version__} listening on http://{host}:{port}", flush=True)
    print(f"config: {cfg['_config_path']}", flush=True)
    print(
        "endpoints: GET /health, POST /v1/chat/completions, POST /v1/responses, POST /v1/messages, POST /v1/messages/count_tokens",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", flush=True)
    finally:
        server.server_close()
        server.ctx.close()
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg_path, db_path, ledger_path = _paths(args)
    cfg = load_config(cfg_path)
    host = args.host or cfg.get("listen_host", "127.0.0.1")
    port = args.port if args.port is not None else cfg.get("listen_port", 8787)
    health: Any
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/health", timeout=2) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        running = True
    except (urllib.error.URLError, OSError, ValueError):
        health = None
        running = False
    notary_entries = 0
    chain_ok: bool | None = None
    canaries = 0
    if db_path.exists():
        notary = Notary(db_path, ledger_path)
        result = notary.verify_chain()
        notary_entries, chain_ok = result["entries"], result["ok"]
        notary.close()
        store = CanaryStore(db_path)
        canaries = len(store.list())
        store.close()
    rules = cfg.get("rules", {})
    _print(
        {
            "version": __version__,
            "running": running,
            "address": f"http://{host}:{port}",
            "health": health,
            "config_path": str(cfg_path),
            "db_path": str(db_path),
            "ledger_path": str(ledger_path),
            "default_sensitivity": cfg.get("default_sensitivity"),
            "upstreams": cfg.get("upstreams"),
            "local_fallback_url": cfg.get("local_fallback_url") or None,
            "egress_allowlist": cfg.get("egress_allowlist"),
            "rules": {"terms": len(rules.get("terms", [])), "regex": len(rules.get("regex", []))},
            "notary_entries": notary_entries,
            "notary_chain_ok": chain_ok,
            "canaries": canaries,
        }
    )
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from .proxy import AuditLog

    _, db_path, _ = _paths(args)
    if not db_path.exists():
        _print([])
        return 0
    log = AuditLog(db_path)
    rows = log.recent(args.limit)
    log.close()
    reveal = _reveal_allowed(args)
    for row in rows:
        for key in ("redaction_kinds", "integrity_detail"):
            if isinstance(row.get(key), str):
                try:
                    row[key] = json.loads(row[key])
                except json.JSONDecodeError:
                    pass
        if not reveal and row.get("canary"):
            row["canary"] = mask_value(row["canary"])
        detail = row.get("integrity_detail")
        if isinstance(detail, dict):
            detail.pop("missing_ids", None)
    _print(rows)
    return 0


def _ensure_rule_ids(rules: dict[str, Any]) -> bool:
    """Assign stable ids (t1.., r1..) to rules that lack one. Returns True if anything changed."""
    changed = False
    for section, prefix in (("terms", "t"), ("regex", "r")):
        used = {r.get("id") for r in rules.get(section, []) if r.get("id")}
        n = 1
        for rule in rules.get(section, []):
            if rule.get("id"):
                continue
            while f"{prefix}{n}" in used:
                n += 1
            rule["id"] = f"{prefix}{n}"
            used.add(rule["id"])
            changed = True
    return changed


def _masked_rules(rules: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for section in ("terms", "regex"):
        out[section] = [{**r, "value": mask_value(r.get("value"))} for r in rules.get(section, [])]
    return out


def cmd_rules(args: argparse.Namespace) -> int:
    cfg_path, _, _ = _paths(args)
    cfg = load_config(cfg_path, create=True)
    rules = cfg.setdefault("rules", {"terms": [], "regex": []})
    if _ensure_rule_ids(rules):
        save_config(cfg, cfg_path)
    if args.rules_cmd == "list":
        _print(rules if _reveal_allowed(args) else _masked_rules(rules))
        return 0
    if args.rules_cmd == "add":
        section = "regex" if args.regex else "terms"
        values: list[str] = []
        if args.from_file:
            try:
                if args.from_file == "-":
                    lines = sys.stdin.read().splitlines()
                else:
                    lines = Path(args.from_file).read_text(encoding="utf-8").splitlines()
            except OSError as exc:
                print(f"cannot read {args.from_file}: {exc}", file=sys.stderr)
                return 2
            values = [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
        elif args.value is not None:
            values = [args.value]
        else:
            print("provide a value or --from-file PATH", file=sys.stderr)
            return 2
        if args.regex:
            import re

            for value in values:
                try:
                    re.compile(value)
                except re.error as exc:
                    print(f"invalid regex: {exc}", file=sys.stderr)
                    return 2
        added = []
        existing = {r.get("value") for r in rules[section]}
        for value in values:
            if value in existing:
                continue
            entry: dict[str, Any] = {"value": value, "sensitivity": args.sensitivity}
            if args.name:
                entry["name"] = args.name
            rules[section].append(entry)
            existing.add(value)
            added.append(entry)
        _ensure_rule_ids(rules)
        save_config(cfg, cfg_path)
        reveal = _reveal_allowed(args)
        _print(
            {
                "added": [{**e, "value": e["value"] if reveal else mask_value(e["value"])} for e in added],
                "skipped_existing": len(values) - len(added),
                "type": section,
            }
        )
        return 0
    if args.rules_cmd == "remove":
        removed = 0
        for sec in ("terms", "regex"):
            before = len(rules[sec])
            rules[sec] = [r for r in rules[sec] if r.get("id") != args.id]
            removed += before - len(rules[sec])
        if removed:
            save_config(cfg, cfg_path)
        _print({"removed": removed, "id": args.id})
        return 0 if removed else 1
    return 2


def cmd_canary(args: argparse.Namespace) -> int:
    cfg_path, db_path, _ = _paths(args)
    cfg = load_config(cfg_path)
    store = CanaryStore(db_path)
    try:
        reveal = _reveal_allowed(args)
        if args.canary_cmd == "create":
            project = args.project or cfg.get("canary", {}).get("project", "default")
            created = store.create(project, args.session)
            if not reveal:
                created = {**created, "token": mask_value(created["token"])}
            _print(created)
            return 0
        if args.canary_cmd == "list":
            rows = store.list()
            if not reveal:
                rows = [{**r, "token": mask_value(r["token"])} for r in rows]
            _print(rows)
            return 0
        if args.canary_cmd == "probe":
            if args.file:
                text = Path(args.file).read_text(encoding="utf-8", errors="replace")
            elif args.text is not None:
                text = args.text
            else:
                text = sys.stdin.read()
            hits = store.probe(text)
            if not reveal:
                hits = [{**h, "token": mask_value(h["token"])} for h in hits]
            _print({"leaked": bool(hits), "matches": hits})
            return 1 if hits else 0
    finally:
        store.close()
    return 2


def cmd_notary(args: argparse.Namespace) -> int:
    _, db_path, ledger_path = _paths(args)
    if args.notary_cmd == "verify-proof":
        bundle = json.loads(Path(args.proof).read_text(encoding="utf-8"))
        payload = Path(args.payload_file).read_bytes() if args.payload_file else None
        result = verify_proof(bundle, payload)
        _print(result)
        return 0 if result["ok"] else 1
    notary = Notary(db_path, ledger_path)
    try:
        if args.notary_cmd == "verify":
            result = notary.verify_chain()
            _print(result)
            return 0 if result["ok"] else 1
        if args.notary_cmd == "export":
            try:
                bundle = notary.export_proof(args.entry_id)
            except KeyError as exc:
                print(str(exc), file=sys.stderr)
                return 1
            text = json.dumps(bundle, ensure_ascii=False, indent=2) + "\n"
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
                _print({"written": args.output, "entry_id": args.entry_id})
            else:
                print(text, end="")
            return 0
        if args.notary_cmd == "list":
            _print(notary.entries()[-args.limit :])
            return 0
    finally:
        notary.close()
    return 2


def _read_text_or_json_content(path: str) -> str:
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return raw
    if isinstance(obj, dict):
        from .integrity import request_text, response_text

        text = response_text(obj) or request_text(obj)
        if text:
            return text
    return raw


def cmd_check_integrity(args: argparse.Namespace) -> int:
    prompt = _read_text_or_json_content(args.prompt)
    response = _read_text_or_json_content(args.response)
    report = check_integrity(prompt, response)
    _print(report.to_dict())
    return 1 if report.status == "INTEGRITY_WARNING" else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="llm-data-guard", description="Local LLM data-supervision gateway")
    parser.add_argument("--version", action="version", version=f"llm-data-guard {__version__}")
    parser.add_argument("--config", help="path to config.json (default: ~/.llm-data-guard/config.json, or $LDG_HOME)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("start", help="run the local gateway")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.add_argument("--quiet", action="store_true", help="suppress per-request access logs")
    p.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="permit binding to a non-loopback address (the gateway has no client authentication)",
    )
    p.set_defaults(func=cmd_start)

    p = sub.add_parser("status", help="show gateway, config and ledger status")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("audit", help="show recent audit log entries (canary tokens masked)")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--reveal", action="store_true", help="show full canary tokens (direct terminal use only)")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("rules", help="manage redaction rules")
    rsub = p.add_subparsers(dest="rules_cmd", required=True)
    ls = rsub.add_parser("list", help="list rules (values masked unless --reveal)")
    ls.add_argument("--reveal", action="store_true", help="show full rule values (direct terminal use only)")
    add = rsub.add_parser("add", help="add a term or regex rule")
    add.add_argument("value", nargs="?")
    add.add_argument("--from-file", help="read one rule value per line from a file ('-' for stdin)")
    add.add_argument("--regex", action="store_true", help="treat value as a regular expression")
    add.add_argument("--sensitivity", choices=SENSITIVITIES, default="internal")
    add.add_argument("--name")
    add.add_argument("--reveal", action="store_true", help="echo the added value unmasked (direct terminal use only)")
    rm = rsub.add_parser("remove", help="remove a rule by its id from 'rules list'")
    rm.add_argument("id")
    p.set_defaults(func=cmd_rules)

    p = sub.add_parser("canary", help="manage canary watermarks")
    csub = p.add_subparsers(dest="canary_cmd", required=True)
    c = csub.add_parser("create", help="create a canary")
    c.add_argument("--project")
    c.add_argument("--session")
    c.add_argument("--reveal", action="store_true", help="show the full token (direct terminal use only)")
    cl = csub.add_parser("list", help="list canaries (tokens masked unless --reveal)")
    cl.add_argument("--reveal", action="store_true", help="show full tokens (direct terminal use only)")
    pr = csub.add_parser("probe", help="check text/file for leaked canaries (exit 1 if found)")
    pr.add_argument("text", nargs="?")
    pr.add_argument("--file")
    pr.add_argument("--reveal", action="store_true", help="show full tokens (direct terminal use only)")
    p.set_defaults(func=cmd_canary)

    p = sub.add_parser("notary", help="verify or export notarization records")
    nsub = p.add_subparsers(dest="notary_cmd", required=True)
    nsub.add_parser("verify", help="verify the hash chain (exit 1 if broken)")
    ex = nsub.add_parser("export", help="export a proof bundle for one entry")
    ex.add_argument("entry_id", type=int)
    ex.add_argument("-o", "--output")
    ls = nsub.add_parser("list", help="list notarized entries")
    ls.add_argument("--limit", type=int, default=20)
    vp = nsub.add_parser("verify-proof", help="verify an exported proof bundle offline")
    vp.add_argument("proof")
    vp.add_argument("--payload-file", help="original request body to compare against the notarized hash")
    p.set_defaults(func=cmd_notary)

    p = sub.add_parser("check-integrity", help="compare a prompt/input file with a model output file")
    p.add_argument("prompt")
    p.add_argument("response")
    p.set_defaults(func=cmd_check_integrity)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
