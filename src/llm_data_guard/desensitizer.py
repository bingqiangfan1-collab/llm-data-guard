"""Deterministic pre-send redaction and post-response restoration.

Sensitive spans are replaced by reversible placeholder tokens such as
`__LDG_001__`. The same original value always maps to the same placeholder
within one request, and the mapping lives only in gateway memory for the
duration of that request.

Redaction is protocol-aware: protocol fields (model, role, type, ids, tool
names, signatures, encrypted content, image data, tool schemas) are never
rewritten, while user text, system content and tool inputs/results are scanned.
Strings that contain embedded JSON (tool-call `arguments`) are redacted and
restored inside the parsed JSON so that escaping stays valid.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any

from .config import SENSITIVITIES, max_sensitivity

PLACEHOLDER_RE = re.compile(r"__LDG_(?:[0-9A-F]{8}_)?(\d{3,})__")
_PLACEHOLDER_LIKE_RE = re.compile(r"__LDG_")

# Built-in detectors. Order matters only for overlap resolution (longer wins).
BUILTIN_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "api_key",
        "confidential",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:"
            r"sk-ant-[A-Za-z0-9_\-]{16,}"
            r"|sk-[A-Za-z0-9_\-]{16,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{30,}"
            r"|github_pat_[A-Za-z0-9_]{30,}"
            r"|xox[abprs]-[A-Za-z0-9\-]{10,}"
            r"|AIza[0-9A-Za-z_\-]{35}"
            r")(?![A-Za-z0-9_])"
        ),
    ),
    (
        "email",
        "internal",
        re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"),
    ),
    (
        "cn_mobile",
        "internal",
        re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    ),
    (
        "intl_phone",
        "internal",
        re.compile(r"(?<![\w+])\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{2,4}[\s\-]?\d{2,4}(?:[\s\-]?\d{2,4})?(?!\d)"),
    ),
    (
        "ipv4",
        "internal",
        re.compile(
            r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"
        ),
    ),
]

# Keys whose string values are protocol metadata and must never be rewritten.
PROTOCOL_KEYS = frozenset(
    {
        "model",
        "role",
        "type",
        "id",
        "tool_use_id",
        "tool_call_id",
        "call_id",
        "signature",
        "encrypted_content",
        "object",
        "status",
        "finish_reason",
        "stop_reason",
        "previous_response_id",
        "response_id",
        "item_id",
    }
)
# Subtrees that describe tool schemas; their structure must stay intact.
SCHEMA_KEYS = frozenset({"input_schema", "parameters", "schema", "json_schema", "output_schema"})
# Keys that hold base64 / image payloads.
BINARY_KEYS = frozenset({"image_url", "b64_json", "file_data"})
# Keys whose string value is itself a JSON document (tool-call arguments).
JSON_STRING_KEYS = frozenset({"arguments", "partial_json"})
# Parent object types whose "name" is a tool name.
TOOL_NAME_PARENT_TYPES = frozenset(
    {"function", "tool_use", "function_call", "custom", "custom_tool_call", "mcp", "server_tool_use", "tool"}
)

_B64_RE = re.compile(r"^[A-Za-z0-9+/\r\n]+={0,2}$")


@dataclass
class Match:
    start: int
    end: int
    value: str
    kind: str
    sensitivity: str


@dataclass
class RedactionResult:
    text: str
    mapping: dict[str, str] = field(default_factory=dict)  # placeholder -> original
    counts: dict[str, int] = field(default_factory=dict)  # kind -> occurrences
    sensitivity: str = "public"
    prefix: str = ""  # random infix used when the input already contains "__LDG_"
    prefix_chosen: bool = False

    @property
    def redaction_count(self) -> int:
        return sum(self.counts.values())


def _json_escape_variants(term: str) -> list[str]:
    """Return JSON-escaped spellings of `term` (e.g. \\u50ac... for Chinese), if different."""
    variants: list[str] = []
    escaped = json.dumps(term, ensure_ascii=True)[1:-1]
    if escaped != term:
        variants.append(escaped)
        upper = re.sub(r"\\u([0-9a-f]{4})", lambda m: "\\u" + m.group(1).upper(), escaped)
        if upper != escaped:
            variants.append(upper)
    plain = json.dumps(term, ensure_ascii=False)[1:-1]
    if plain != term and plain not in variants:
        variants.append(plain)
    return variants


class Desensitizer:
    def __init__(self, terms: list[dict[str, Any]] | None = None, regex_rules: list[dict[str, Any]] | None = None):
        self.terms: list[tuple[str, str]] = []
        for rule in terms or []:
            value = str(rule.get("value", ""))
            if value:
                sens = rule.get("sensitivity", "internal")
                self.terms.append((value, sens if sens in SENSITIVITIES else "internal"))
        # Longer terms first so "ABC-123" wins over "ABC".
        self.terms.sort(key=lambda t: len(t[0]), reverse=True)
        self.regex_rules: list[tuple[str, str, re.Pattern[str]]] = []
        for rule in regex_rules or []:
            pattern = str(rule.get("value", ""))
            if not pattern:
                continue
            sens = rule.get("sensitivity", "internal")
            name = str(rule.get("name") or "custom_regex")
            self.regex_rules.append((name, sens if sens in SENSITIVITIES else "internal", re.compile(pattern)))

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> Desensitizer:
        rules = cfg.get("rules", {})
        return cls(rules.get("terms", []), rules.get("regex", []))

    def find_matches(self, text: str) -> list[Match]:
        found: list[Match] = []
        for kind, sens, pattern in BUILTIN_PATTERNS:
            for m in pattern.finditer(text):
                found.append(Match(m.start(), m.end(), m.group(0), kind, sens))
        for name, sens, pattern in self.regex_rules:
            for m in pattern.finditer(text):
                if m.end() > m.start():
                    found.append(Match(m.start(), m.end(), m.group(0), name, sens))
        for term, sens in self.terms:
            for needle in (term, *_json_escape_variants(term)):
                start = text.find(needle)
                while start != -1:
                    found.append(Match(start, start + len(needle), needle, "term", sens))
                    start = text.find(needle, start + len(needle))
        if not found:
            return []
        # Resolve overlaps: merge overlapping spans into their union and keep the
        # highest sensitivity among the merged matches.
        found.sort(key=lambda m: (m.start, -(m.end - m.start)))
        merged: list[Match] = []
        for m in found:
            if merged and m.start < merged[-1].end:
                cur = merged[-1]
                if m.end > cur.end:
                    cur.end = m.end
                    cur.value = text[cur.start : cur.end]
                if max_sensitivity(cur.sensitivity, m.sensitivity) != cur.sensitivity:
                    cur.sensitivity = m.sensitivity
                    cur.kind = m.kind
                continue
            merged.append(Match(m.start, m.end, m.value, m.kind, m.sensitivity))
        return merged

    def redact(self, text: str, state: RedactionResult | None = None) -> RedactionResult:
        """Redact `text`. Pass an existing `state` to share placeholder numbering across strings."""
        state = state or RedactionResult(text="")
        if not state.prefix_chosen:
            state.prefix = choose_prefix([text])
            state.prefix_chosen = True
        reverse = {v: k for k, v in state.mapping.items()}
        matches = self.find_matches(text)
        out: list[str] = []
        pos = 0
        for m in matches:
            out.append(text[pos : m.start])
            token = reverse.get(m.value)
            if token is None:
                token = f"__LDG_{state.prefix}{len(state.mapping) + 1:03d}__"
                state.mapping[token] = m.value
                reverse[m.value] = token
            out.append(token)
            state.counts[m.kind] = state.counts.get(m.kind, 0) + 1
            state.sensitivity = max_sensitivity(state.sensitivity, m.sensitivity)
            pos = m.end
        out.append(text[pos:])
        state.text = "".join(out)
        return state

    def classify(self, text: str) -> str:
        level = "public"
        for m in self.find_matches(text):
            level = max_sensitivity(level, m.sensitivity)
        return level


def choose_prefix(strings: list[str]) -> str:
    """Pick a placeholder infix that cannot collide with placeholder-like input text."""
    if not any(_PLACEHOLDER_LIKE_RE.search(s) for s in strings):
        return ""
    while True:
        prefix = secrets.token_hex(4).upper() + "_"
        if not any(f"__LDG_{prefix}" in s for s in strings):
            return prefix


def _looks_like_json(text: str) -> bool:
    s = text.strip()
    return len(s) >= 2 and s[0] in "{[" and s[-1] in "}]"


def _is_binary_blob(text: str) -> bool:
    if text.startswith("data:"):
        return True
    return len(text) > 256 and bool(_B64_RE.match(text))


def _parse_json_container(text: str) -> Any | None:
    if not _looks_like_json(text):
        return None
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    return obj if isinstance(obj, (dict, list)) else None


def _dump_like(original: str, obj: Any) -> str:
    """Serialize `obj` with roughly the same spacing/escaping style as `original`."""
    ascii_only = original.isascii() and "\\u" in original
    compact = '": ' not in original and '", ' not in original
    seps = (",", ":") if compact else (", ", ": ")
    return json.dumps(obj, ensure_ascii=ascii_only, separators=seps)


def _is_tool_name_parent(parent: dict[str, Any]) -> bool:
    ptype = parent.get("type")
    if isinstance(ptype, str) and ptype in TOOL_NAME_PARENT_TYPES:
        return True
    # Tool definitions: {"name": ..., "input_schema": {...}} / {"name": ..., "parameters": {...}}
    if "name" not in parent:
        return False
    # Definitions carry a schema; calls carry "arguments" (chat) or sit next to call_id / tool ids.
    return any(k in parent for k in ("input_schema", "parameters", "arguments", "call_id", "tool_use_id"))


def redact_json(obj: Any, desensitizer: Desensitizer, state: RedactionResult | None = None) -> tuple[Any, RedactionResult]:
    """Redact user-controlled strings inside a request body, leaving protocol fields intact."""
    state = state or RedactionResult(text="")
    if not state.prefix_chosen:
        state.prefix = choose_prefix(collect_strings(obj))
        state.prefix_chosen = True

    def redact_str(text: str, key: str | None) -> str:
        if key in JSON_STRING_KEYS or _looks_like_json(text):
            embedded = _parse_json_container(text)
            if embedded is not None:
                # Inside embedded JSON every string value is user/tool data, so protocol-key
                # exemptions do not apply there.
                return _dump_like(text, walk_data(embedded))
        return desensitizer.redact(text, state).text

    def walk_data(node: Any) -> Any:
        if isinstance(node, str):
            return redact_str(node, None)
        if isinstance(node, list):
            return [walk_data(x) for x in node]
        if isinstance(node, dict):
            return {k: walk_data(v) for k, v in node.items()}
        return node

    def walk(node: Any, key: str | None, parent: dict[str, Any] | None) -> Any:
        if isinstance(node, str):
            if key in PROTOCOL_KEYS or key in BINARY_KEYS:
                return node
            if (
                key == "data"
                and parent is not None
                and (parent.get("type") in ("base64", "redacted_thinking") or "media_type" in parent or _is_binary_blob(node))
            ):
                return node
            if key == "name" and parent is not None and _is_tool_name_parent(parent):
                return node
            return redact_str(node, key)
        if isinstance(node, list):
            return [walk(x, key, parent) for x in node]
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k in SCHEMA_KEYS:
                    out[k] = v
                else:
                    out[k] = walk(v, k, node)
            return out
        return node

    return walk(obj, None, None), state


def restore_text(text: str, mapping: dict[str, str]) -> str:
    if not mapping or "__LDG_" not in text:
        return text

    def repl(m: re.Match[str]) -> str:
        return mapping.get(m.group(0), m.group(0))

    return PLACEHOLDER_RE.sub(repl, text)


def _restore_node(node: Any, mapping: dict[str, str]) -> Any:
    if isinstance(node, str):
        if "__LDG_" not in node:
            return node
        inner = _parse_json_container(node)
        if inner is not None:
            restored = _restore_node(inner, mapping)
            return node if restored == inner else _dump_like(node, restored)
        return restore_text(node, mapping)
    if isinstance(node, list):
        return [_restore_node(x, mapping) for x in node]
    if isinstance(node, dict):
        return {k: _restore_node(v, mapping) for k, v in node.items()}
    return node


def restore_json(obj: Any, mapping: dict[str, str]) -> Any:
    """Restore placeholders. Embedded JSON strings are restored inside the parsed JSON."""
    if not mapping:
        return obj
    return _restore_node(obj, mapping)


def collect_strings(obj: Any) -> list[str]:
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, list):
            for x in node:
                walk(x)
        elif isinstance(node, dict):
            for v in node.values():
                walk(v)

    walk(obj)
    return out
