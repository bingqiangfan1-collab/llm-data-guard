"""Convert a complete (restored, checked) JSON response into a valid SSE stream.

The gateway runs the whole supervision pipeline against a non-streaming upstream
response, then re-emits the result as server-sent events in the format the
client's API uses. Tool calls, thinking blocks, usage and stop reasons are
preserved.
"""

from __future__ import annotations

import json
from typing import Any


def _event(data: Any, event: str | None = None) -> str:
    payload = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    prefix = f"event: {event}\n" if event else ""
    return f"{prefix}data: {payload}\n\n"


def _split_text(text: str, size: int = 400) -> list[str]:
    if not text:
        return []
    return [text[i : i + size] for i in range(0, len(text), size)]


def chat_completions_sse(resp: dict[str, Any]) -> str:
    base = {
        "id": resp.get("id", "chatcmpl-ldg"),
        "object": "chat.completion.chunk",
        "created": resp.get("created", 0),
        "model": resp.get("model"),
    }
    if "system_fingerprint" in resp:
        base["system_fingerprint"] = resp["system_fingerprint"]
    out: list[str] = []
    for choice in resp.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        index = choice.get("index", 0)
        msg = choice.get("message") or {}
        first: dict[str, Any] = {"role": msg.get("role", "assistant")}
        out.append(_event({**base, "choices": [{"index": index, "delta": first, "finish_reason": None, "logprobs": None}]}))
        reasoning = msg.get("reasoning_content", msg.get("reasoning"))
        if isinstance(reasoning, str) and reasoning:
            key = "reasoning_content" if "reasoning_content" in msg else "reasoning"
            for piece in _split_text(reasoning):
                out.append(_event({**base, "choices": [{"index": index, "delta": {key: piece}, "finish_reason": None}]}))
        content = msg.get("content")
        if isinstance(content, str):
            for piece in _split_text(content):
                out.append(_event({**base, "choices": [{"index": index, "delta": {"content": piece}, "finish_reason": None}]}))
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    for piece in _split_text(part["text"]):
                        out.append(_event({**base, "choices": [{"index": index, "delta": {"content": piece}, "finish_reason": None}]}))
        if isinstance(msg.get("refusal"), str) and msg["refusal"]:
            out.append(_event({**base, "choices": [{"index": index, "delta": {"refusal": msg["refusal"]}, "finish_reason": None}]}))
        for i, call in enumerate(msg.get("tool_calls") or []):
            if not isinstance(call, dict):
                continue
            fn = call.get("function") or {}
            head = {
                "index": call.get("index", i),
                "id": call.get("id"),
                "type": call.get("type", "function"),
                "function": {"name": fn.get("name", ""), "arguments": ""},
            }
            out.append(_event({**base, "choices": [{"index": index, "delta": {"tool_calls": [head]}, "finish_reason": None}]}))
            for piece in _split_text(fn.get("arguments") or ""):
                delta = {"tool_calls": [{"index": call.get("index", i), "function": {"arguments": piece}}]}
                out.append(_event({**base, "choices": [{"index": index, "delta": delta, "finish_reason": None}]}))
        if isinstance(msg.get("function_call"), dict):
            fc = msg["function_call"]
            out.append(
                _event(
                    {
                        **base,
                        "choices": [
                            {
                                "index": index,
                                "delta": {"function_call": {"name": fc.get("name", ""), "arguments": fc.get("arguments", "")}},
                                "finish_reason": None,
                            }
                        ],
                    }
                )
            )
        final = {"index": index, "delta": {}, "finish_reason": choice.get("finish_reason") or "stop", "logprobs": None}
        out.append(_event({**base, "choices": [final]}))
    if not resp.get("choices"):
        out.append(_event({**base, "choices": []}))
    if isinstance(resp.get("usage"), dict):
        out.append(_event({**base, "choices": [], "usage": resp["usage"]}))
    out.append(_event("[DONE]"))
    return "".join(out)


def messages_sse(resp: dict[str, Any]) -> str:
    start_message = {k: v for k, v in resp.items() if k not in ("content", "stop_reason", "stop_sequence")}
    start_message["content"] = []
    start_message["stop_reason"] = None
    start_message["stop_sequence"] = None
    usage = dict(resp.get("usage") or {})
    if usage:
        start_usage = dict(usage)
        for key in ("output_tokens",):
            if key in start_usage:
                start_usage[key] = 0
        start_message["usage"] = start_usage
    out = [_event({"type": "message_start", "message": start_message}, "message_start")]
    for index, block in enumerate(resp.get("content") or []):
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "text":
            out.append(
                _event(
                    {"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}}, "content_block_start"
                )
            )
            for piece in _split_text(block.get("text") or ""):
                out.append(
                    _event(
                        {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": piece}},
                        "content_block_delta",
                    )
                )
        elif btype == "thinking":
            out.append(
                _event(
                    {"type": "content_block_start", "index": index, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
                    "content_block_start",
                )
            )
            for piece in _split_text(block.get("thinking") or ""):
                out.append(
                    _event(
                        {"type": "content_block_delta", "index": index, "delta": {"type": "thinking_delta", "thinking": piece}},
                        "content_block_delta",
                    )
                )
            if block.get("signature"):
                out.append(
                    _event(
                        {
                            "type": "content_block_delta",
                            "index": index,
                            "delta": {"type": "signature_delta", "signature": block["signature"]},
                        },
                        "content_block_delta",
                    )
                )
        elif btype == "tool_use":
            head = {k: v for k, v in block.items() if k != "input"}
            head["input"] = {}
            out.append(_event({"type": "content_block_start", "index": index, "content_block": head}, "content_block_start"))
            serialized = json.dumps(block.get("input", {}), ensure_ascii=False)
            for piece in _split_text(serialized):
                out.append(
                    _event(
                        {"type": "content_block_delta", "index": index, "delta": {"type": "input_json_delta", "partial_json": piece}},
                        "content_block_delta",
                    )
                )
        else:
            out.append(_event({"type": "content_block_start", "index": index, "content_block": block}, "content_block_start"))
        out.append(_event({"type": "content_block_stop", "index": index}, "content_block_stop"))
    delta: dict[str, Any] = {
        "type": "message_delta",
        "delta": {"stop_reason": resp.get("stop_reason"), "stop_sequence": resp.get("stop_sequence")},
    }
    if usage:
        delta["usage"] = {
            k: v
            for k, v in usage.items()
            if k in ("output_tokens", "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        }
    out.append(_event(delta, "message_delta"))
    out.append(_event({"type": "message_stop"}, "message_stop"))
    return "".join(out)


def responses_sse(resp: dict[str, Any]) -> str:
    seq = 0
    out: list[str] = []

    def emit(event_type: str, **fields: Any) -> None:
        nonlocal seq
        out.append(_event({"type": event_type, "sequence_number": seq, **fields}, event_type))
        seq += 1

    skeleton = {k: v for k, v in resp.items() if k != "output"}
    skeleton["output"] = []
    skeleton["status"] = "in_progress"
    emit("response.created", response=skeleton)
    emit("response.in_progress", response=skeleton)
    for out_index, item in enumerate(resp.get("output") or []):
        if not isinstance(item, dict):
            continue
        item_id = item.get("id", f"item_{out_index}")
        added = dict(item)
        itype = item.get("type")
        if itype == "message":
            added["content"] = []
            added["status"] = "in_progress"
        elif itype in ("function_call", "custom_tool_call"):
            key = "arguments" if itype == "function_call" else "input"
            added[key] = ""
            added["status"] = "in_progress"
        emit("response.output_item.added", output_index=out_index, item=added)
        if itype == "message":
            for c_index, part in enumerate(item.get("content") or []):
                if not isinstance(part, dict):
                    continue
                empty = dict(part)
                if isinstance(part.get("text"), str):
                    empty["text"] = ""
                emit("response.content_part.added", item_id=item_id, output_index=out_index, content_index=c_index, part=empty)
                if part.get("type") == "output_text":
                    for piece in _split_text(part.get("text") or ""):
                        emit(
                            "response.output_text.delta",
                            item_id=item_id,
                            output_index=out_index,
                            content_index=c_index,
                            delta=piece,
                            logprobs=[],
                        )
                    emit(
                        "response.output_text.done",
                        item_id=item_id,
                        output_index=out_index,
                        content_index=c_index,
                        text=part.get("text") or "",
                        logprobs=[],
                    )
                elif part.get("type") == "refusal":
                    emit(
                        "response.refusal.delta",
                        item_id=item_id,
                        output_index=out_index,
                        content_index=c_index,
                        delta=part.get("refusal", ""),
                    )
                    emit(
                        "response.refusal.done",
                        item_id=item_id,
                        output_index=out_index,
                        content_index=c_index,
                        refusal=part.get("refusal", ""),
                    )
                emit("response.content_part.done", item_id=item_id, output_index=out_index, content_index=c_index, part=part)
        elif itype in ("function_call", "custom_tool_call"):
            key = "arguments" if itype == "function_call" else "input"
            ev = "response.function_call_arguments" if itype == "function_call" else "response.custom_tool_call_input"
            for piece in _split_text(item.get(key) or ""):
                emit(f"{ev}.delta", item_id=item_id, output_index=out_index, delta=piece)
            emit(f"{ev}.done", item_id=item_id, output_index=out_index, **{key: item.get(key) or ""})
        elif itype == "reasoning":
            for s_index, part in enumerate(item.get("summary") or []):
                if not isinstance(part, dict):
                    continue
                emit(
                    "response.reasoning_summary_part.added",
                    item_id=item_id,
                    output_index=out_index,
                    summary_index=s_index,
                    part={**part, "text": ""},
                )
                for piece in _split_text(part.get("text") or ""):
                    emit(
                        "response.reasoning_summary_text.delta", item_id=item_id, output_index=out_index, summary_index=s_index, delta=piece
                    )
                emit(
                    "response.reasoning_summary_text.done",
                    item_id=item_id,
                    output_index=out_index,
                    summary_index=s_index,
                    text=part.get("text") or "",
                )
                emit("response.reasoning_summary_part.done", item_id=item_id, output_index=out_index, summary_index=s_index, part=part)
        emit("response.output_item.done", output_index=out_index, item=item)
    final_type = "response.completed"
    if resp.get("status") == "incomplete":
        final_type = "response.incomplete"
    elif resp.get("status") == "failed":
        final_type = "response.failed"
    emit(final_type, response=resp)
    return "".join(out)


def to_sse(api: str, resp: dict[str, Any]) -> str:
    if api == "anthropic":
        return messages_sse(resp)
    if api == "responses":
        return responses_sse(resp)
    return chat_completions_sse(resp)
