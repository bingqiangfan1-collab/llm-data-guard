"""Bidirectional anti-silent-deletion verification.

Extracts structured records (JSON arrays of objects, CSV/TSV tables, Markdown
tables, numbered/bulleted lists, FASTA sequences) and explicit record IDs from
the request, then checks whether the model output silently dropped rows or IDs.

This is a heuristic: it warns, it never blocks. Status values:
  OK                 - structured input found and output preserves it
  INTEGRITY_WARNING  - missing IDs/sequences or an unexpected count drop
  NOT_APPLICABLE     - no structured records detected in the request
  DISABLED           - integrity checking turned off
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any

STATUS_OK = "OK"
STATUS_WARNING = "INTEGRITY_WARNING"
STATUS_NA = "NOT_APPLICABLE"
STATUS_DISABLED = "DISABLED"

ID_KEYS = ("id", "ID", "Id", "uid", "uuid", "key", "record_id", "sample_id", "编号", "序号")

FASTA_HEADER_RE = re.compile(r"^>\s*(\S+)", re.MULTILINE)
LIST_ITEM_RE = re.compile(r"^\s*(?:\d{1,5}[.)、]|[-*+]\s|\d{1,5}[.)、])\s*\S", re.MULTILINE)
EXPLICIT_ID_RE = re.compile(r"(?:\b(?:id|ID|Id|uid|record|sample|seq)\s*[:=#]\s*|#)([A-Za-z0-9][A-Za-z0-9_.\-]{1,63})")
MD_SEPARATOR_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$")


@dataclass
class Structure:
    kind: str
    count: int
    ids: list[str] = field(default_factory=list)


@dataclass
class IntegrityReport:
    status: str
    input_records: int = 0
    output_records: int = 0
    missing_ids: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    structures: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "input_records": self.input_records,
            "output_records": self.output_records,
            "missing_ids": self.missing_ids,
            "details": self.details,
            "structures": self.structures,
        }


def _json_candidates(text: str) -> list[Any]:
    found: list[Any] = []
    stripped = text.strip()
    try:
        found.append(json.loads(stripped))
        return found
    except (json.JSONDecodeError, ValueError):
        pass
    decoder = json.JSONDecoder()
    for m in re.finditer(r"[\[{]", text):
        try:
            obj, _ = decoder.raw_decode(text, m.start())
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, (list, dict)):
            found.append(obj)
    return found


def _record_id(obj: dict[str, Any]) -> str | None:
    for key in ID_KEYS:
        if key in obj and isinstance(obj[key], (str, int)) and not isinstance(obj[key], bool):
            return str(obj[key])
    return None


def _json_structures(text: str) -> list[Structure]:
    out: list[Structure] = []
    seen: set[int] = set()

    def visit(node: Any) -> None:
        if isinstance(node, list):
            dicts = [x for x in node if isinstance(x, dict)]
            if len(dicts) >= 2 and len(dicts) == len(node) and id(node) not in seen:
                seen.add(id(node))
                ids = [rid for rid in (_record_id(d) for d in dicts) if rid is not None]
                out.append(Structure("json_records", len(dicts), ids))
            for x in node:
                visit(x)
        elif isinstance(node, dict):
            for v in node.values():
                visit(v)

    for cand in _json_candidates(text):
        visit(cand)
    return out


def _fasta_structure(text: str) -> Structure | None:
    ids = FASTA_HEADER_RE.findall(text)
    if not ids:
        return None
    return Structure("fasta", len(ids), ids)


def _split_md_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def _markdown_tables(text: str) -> list[Structure]:
    lines = text.splitlines()
    out: list[Structure] = []
    i = 0
    while i < len(lines) - 1:
        if "|" in lines[i] and MD_SEPARATOR_RE.match(lines[i + 1]):
            header = _split_md_row(lines[i])
            rows: list[list[str]] = []
            j = i + 2
            while j < len(lines) and "|" in lines[j] and lines[j].strip():
                rows.append(_split_md_row(lines[j]))
                j += 1
            id_col = next((k for k, h in enumerate(header) if h in ID_KEYS or h.lower() == "id"), 0)
            ids = [r[id_col] for r in rows if len(r) > id_col and r[id_col]]
            out.append(Structure("markdown_table", len(rows), ids))
            i = j
        else:
            i += 1
    return out


def _delimited_tables(text: str) -> list[Structure]:
    out: list[Structure] = []
    block: list[str] = []

    def flush() -> None:
        if len(block) < 3:
            return
        for delim, kind in ((",", "csv"), ("\t", "tsv")):
            if not all(delim in ln for ln in block):
                continue
            try:
                rows = list(csv.reader(io.StringIO("\n".join(block)), delimiter=delim))
            except csv.Error:
                continue
            widths = {len(r) for r in rows}
            if len(widths) == 1 and widths.pop() >= 2:
                header = [h.strip() for h in rows[0]]
                id_col = next((k for k, h in enumerate(header) if h in ID_KEYS or h.lower() == "id"), 0)
                body = rows[1:]
                ids = [r[id_col].strip() for r in body if len(r) > id_col and r[id_col].strip()]
                out.append(Structure(kind, len(body), ids))
                return

    for line in text.splitlines():
        if line.strip() and ("," in line or "\t" in line) and "|" not in line:
            block.append(line)
        else:
            flush()
            block = []
    flush()
    return out


def _list_structure(text: str) -> Structure | None:
    items = LIST_ITEM_RE.findall(text)
    if len(items) < 3:
        return None
    return Structure("list", len(items), [])


def extract_structures(text: str) -> list[Structure]:
    structures: list[Structure] = []
    fasta = _fasta_structure(text)
    if fasta:
        structures.append(fasta)
    structures.extend(_json_structures(text))
    structures.extend(_markdown_tables(text))
    structures.extend(_delimited_tables(text))
    if not structures:
        lst = _list_structure(text)
        if lst:
            structures.append(lst)
    return structures


def _count_output(kind: str, text: str) -> int:
    if kind == "fasta":
        return len(FASTA_HEADER_RE.findall(text))
    if kind == "json_records":
        js = _json_structures(text)
        return max((s.count for s in js), default=0)
    if kind == "markdown_table":
        return sum(s.count for s in _markdown_tables(text))
    if kind in ("csv", "tsv"):
        tables = _delimited_tables(text)
        if tables:
            return sum(s.count for s in tables)
        return sum(s.count for s in _markdown_tables(text))
    if kind == "list":
        return len(LIST_ITEM_RE.findall(text))
    return 0


def _id_present(rid: str, text: str) -> bool:
    if not rid:
        return True
    pattern = r"(?<![A-Za-z0-9_])" + re.escape(rid) + r"(?![A-Za-z0-9_])"
    return re.search(pattern, text) is not None


HEX_COLOR_RE = re.compile(r"^(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$")


def _explicit_ids(text: str) -> list[str]:
    ids = []
    for m in EXPLICIT_ID_RE.finditer(text or ""):
        rid = m.group(1)
        # "#ff0000" style colour codes are not record ids.
        if m.group(0).startswith("#") and HEX_COLOR_RE.match(rid) and any(c.isdigit() or c in "abcdefABCDEF" for c in rid):
            if re.fullmatch(r"[0-9A-Fa-f]+", rid):
                continue
        ids.append(rid)
    return ids


def _output_has_kind(kind: str, text: str) -> bool:
    if kind == "fasta":
        return bool(FASTA_HEADER_RE.search(text))
    if kind == "json_records":
        return bool(_json_structures(text))
    if kind == "markdown_table":
        return bool(_markdown_tables(text))
    if kind in ("csv", "tsv"):
        return bool(_delimited_tables(text) or _markdown_tables(text))
    return False


def _overlap_ratio(ids: list[str], text: str) -> tuple[list[str], list[str]]:
    present = [rid for rid in ids if _id_present(rid, text)]
    missing = [rid for rid in ids if rid not in present]
    return present, missing


def check_integrity(input_text: str, output_text: str, enabled: bool = True, strict: bool = False) -> IntegrityReport:
    """Warn only when the output looks like a transformed copy of the same structured data.

    A warning requires the output to contain the same kind of structure and to
    share at least one record ID with the input (or, for structures without IDs,
    to share row content). Summaries, prose and unrelated lists never warn.
    With strict=True, a count drop between same-kind structures warns even
    without ID overlap.
    """
    if not enabled:
        return IntegrityReport(STATUS_DISABLED)
    structures = [s for s in extract_structures(input_text or "") if s.kind != "list"]
    explicit_ids = _explicit_ids(input_text or "")
    if not structures and not explicit_ids:
        return IntegrityReport(STATUS_NA)

    report = IntegrityReport(STATUS_OK, structures=[s.kind for s in structures])
    output_text = output_text or ""
    warning = False
    comparable = False

    for s in structures:
        report.input_records += s.count
        ids = list(dict.fromkeys(s.ids))
        out_count = _count_output(s.kind, output_text)
        report.output_records += out_count
        same_kind = _output_has_kind(s.kind, output_text)
        present, missing = _overlap_ratio(ids, output_text)
        if not same_kind:
            report.details.append(f"{s.kind}: output does not reproduce this structure; treated as summary")
            continue
        if ids:
            if not present:
                if strict and out_count and out_count < s.count:
                    comparable = True
                    warning = True
                    report.details.append(f"{s.kind}: input has {s.count} records, output has {out_count}")
                else:
                    report.details.append(f"{s.kind}: output shares no record ids with input; treated as different data")
                continue
            comparable = True
            if missing:
                warning = True
                report.missing_ids.extend(missing)
                report.details.append(f"{s.kind}: {len(missing)} of {len(ids)} record ids missing from output")
            if out_count and out_count < s.count and (strict or not missing):
                warning = True
                report.details.append(f"{s.kind}: input has {s.count} records, output has {out_count}")
        else:
            # No ids: require overlapping row content to consider it a copy.
            if out_count and out_count < s.count and strict:
                comparable = True
                warning = True
                report.details.append(f"{s.kind}: input has {s.count} records, output has {out_count}")
            elif out_count:
                comparable = True

    if explicit_ids and not structures:
        ids = list(dict.fromkeys(explicit_ids))
        present, missing = _overlap_ratio(ids, output_text)
        report.input_records += len(ids)
        report.output_records += len(present)
        if present and missing and len(present) >= len(missing):
            comparable = True
            warning = True
            report.missing_ids.extend(missing)
            report.details.append(f"explicit ids: {len(missing)} of {len(ids)} missing from output")

    if not comparable and report.status == STATUS_OK and not structures and not explicit_ids:
        report.status = STATUS_NA
    report.missing_ids = list(dict.fromkeys(report.missing_ids))
    if warning:
        report.status = STATUS_WARNING
    return report


def request_text(payload: dict[str, Any]) -> str:
    """Concatenate user-visible text from an OpenAI or Anthropic request body."""
    parts: list[str] = []

    def add_content(content: Any) -> None:
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif isinstance(block, str):
                    parts.append(block)

    add_content(payload.get("system"))
    for msg in payload.get("messages") or []:
        if isinstance(msg, dict):
            add_content(msg.get("content"))
    if isinstance(payload.get("prompt"), str):
        parts.append(payload["prompt"])
    if isinstance(payload.get("instructions"), str):
        parts.append(payload["instructions"])
    inp = payload.get("input")
    if isinstance(inp, str):
        parts.append(inp)
    elif isinstance(inp, list):
        for item in inp:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                add_content(item.get("content"))
                if isinstance(item.get("output"), str):
                    parts.append(item["output"])
                if isinstance(item.get("arguments"), str):
                    parts.append(item["arguments"])
    return "\n".join(parts)


def response_text(payload: Any) -> str:
    """Concatenate assistant text from an OpenAI or Anthropic response body."""
    parts: list[str] = []
    if not isinstance(payload, dict):
        return ""
    for choice in payload.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        msg = choice.get("message") or {}
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
        if isinstance(msg, dict):
            for call in msg.get("tool_calls") or []:
                fn = call.get("function") if isinstance(call, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    parts.append(fn["arguments"])
        if isinstance(choice.get("text"), str):
            parts.append(choice["text"])
    for item in payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        for block in item.get("content") or []:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        if item.get("type") in ("function_call", "custom_tool_call"):
            for key in ("arguments", "input"):
                if isinstance(item.get(key), str):
                    parts.append(item[key])
    if isinstance(payload.get("output_text"), str):
        parts.append(payload["output_text"])
    content = payload.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict):
                if isinstance(block.get("text"), str):
                    parts.append(block["text"])
                if block.get("type") == "tool_use" and "input" in block:
                    parts.append(json.dumps(block["input"], ensure_ascii=False))
    elif isinstance(content, str):
        parts.append(content)
    return "\n".join(parts)
