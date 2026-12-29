# llm-data-guard

**本地第三方 LLM 数据监管网关 + 配套 Skill** · Independent local LLM data-supervision gateway with a companion Skill.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-green.svg)

## 简介 / Overview

`llm-data-guard` 是一个运行在本机、位于 AI 客户端与云端大模型之间的独立代理（默认 `127.0.0.1:8787`）。它兼容 OpenAI `/v1/chat/completions`、OpenAI `/v1/responses`、Anthropic `/v1/messages` 与 `/v1/messages/count_tokens`，支持流式（`stream: true`）请求。因为监管逻辑在模型之外的独立进程里执行，模型本身无法跳过它。

`llm-data-guard` is a local reverse proxy that runs outside the model, between your AI client and cloud LLM APIs. It speaks the OpenAI Chat Completions, OpenAI Responses and Anthropic Messages APIs, including streaming requests. A companion Skill gives you and your agent safe commands to inspect and manage it.

每个请求经过的流水线 / Pipeline for each request:

1. **存证 Notarize**：对脱敏前的原始请求体计算 SHA-256，追加到防篡改哈希链（SQLite + JSONL）。
2. **分级与路由 Classify / route**：按默认级别、请求头 `X-LDG-Sensitivity` 和命中规则的最高密级决定去向，并检查出站主机白名单与 HTTPS 要求。
3. **脱敏 Desensitize**：`internal` 请求发往云端前，把敏感值替换为可还原的占位符 `__LDG_001__`。协议字段（model、role、type、各类 id、工具名、签名、encrypted_content、图片数据、工具 schema）不会被改写。
4. **金丝雀 Canary**：向云端请求注入随机、不含项目名的标记 `LDG-CANARY-<32 hex>`；本地路由不注入。
5. **转发 Forward** 到云端或本地模型（不跟随重定向）。
6. **还原 Restore**：响应返回客户端前把占位符还原为原值，并移除金丝雀标记。
7. **完整性 Integrity**：仅当响应看起来是同一份结构化数据的改写副本时，才标记 `INTEGRITY_WARNING`（通过响应头和审计日志报告，不改写响应体）。
8. **审计 Audit**：写入本地审计日志（不保存原文）。

流式请求：网关向上游发送非流式请求，完成还原与检查后，再按对应 API 的 SSE 事件格式输出，保留工具调用、thinking 块、usage 和停止原因。因此流式客户端会在完整响应生成后才开始收到事件。错误响应始终是 JSON。

## 架构 / Architecture

```mermaid
flowchart LR
    C[Claude Code / Codex / SDK] -->|127.0.0.1:8787| G
    subgraph G[llm-data-guard local proxy]
        N[1 Notarize SHA-256 hash chain] --> R[2 Classify + route + egress allowlist]
        R --> D[3 Desensitize]
        D --> K[4 Canary]
        K --> F[5 Forward]
        F --> S[6 Restore placeholders]
        S --> I[7 Integrity check]
        I --> A[8 Audit log]
    end
    F -->|public / internal desensitized| Cloud[Cloud LLM API]
    F -->|confidential only| Local[Local model: Ollama / vLLM]
    R -->|confidential, no local endpoint| Block[403 fail closed]
    SK[Companion Skill] -. management CLI only .-> G
```

## 1 分钟上手 / Quickstart

```bash
pipx install git+https://github.com/bingqiangfan1-collab/llm-data-guard
# or:
git clone https://github.com/bingqiangfan1-collab/llm-data-guard
cd llm-data-guard && pip install .

llm-data-guard start              # listens on http://127.0.0.1:8787
```

Then point a client at it:

```bash
# Claude Code
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
```

Check it:

```bash
curl -s http://127.0.0.1:8787/health
ldg status
ldg audit
```

Runtime requirement: Python 3.10+ standard library only. `pytest`, `ruff` and `build` are development dependencies.

## 配置 / Configuration

Default file: `~/.llm-data-guard/config.json` (override with `--config PATH` or `LDG_HOME`). The database `guard.db` and ledger `notary.jsonl` live next to the config file. The directory is created with mode 0700 and these files with mode 0600.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen_host` / `listen_port` | `127.0.0.1` / `8787` | Bind address. Non-loopback hosts are refused unless `allow_non_loopback` is true |
| `allow_non_loopback` | `false` | Explicit opt-in for binding outside loopback (the gateway has no client authentication) |
| `upstreams.openai` / `upstreams.anthropic` | official API hosts | Cloud upstream base URLs. `/v1/responses` uses the OpenAI upstream |
| `local_fallback_url` | `""` | Local/intranet model (Ollama, vLLM). Required for `confidential` |
| `local_fallback_model` | `""` | Optional model name substituted into requests sent to the local fallback |
| `egress_allowlist` | OpenAI + Anthropic hosts | Hosts allowed for egress. Loopback and the local fallback host are always allowed |
| `default_sensitivity` | `internal` | Level used when no header is sent |
| `restore_placeholders` | `true` | Restore original values in responses |
| `canary.enabled` / `canary.project` | `true` / `default` | Canary injection. The project name is stored locally only and never appears in the token |
| `integrity.enabled` | `true` | Integrity warnings |
| `tsa_url` | `""` | Optional RFC 3161 timestamp authority |
| `rules.terms` / `rules.regex` | `[]` | `{"id": "t1", "value": "...", "sensitivity": "internal\|confidential", "name": "..."}` |

Environment: `LDG_LOCAL_FALLBACK_API_KEY` optionally authenticates to the local fallback. The client's own cloud credentials (`Authorization`, `x-api-key`) are never forwarded to the local fallback.

Upstreams that are not loopback or private IP addresses must use `https`. Upstream redirects are not followed.

If `config.json` becomes unreadable while the gateway is running, the last successfully loaded rules stay in force. If no configuration was ever loaded successfully, requests are refused with HTTP 503 (fail closed).

### 密级策略 / Sensitivity policy

| Level | Behavior |
| --- | --- |
| `public` | Forwarded to the cloud unchanged, with audit logging |
| `internal` | Desensitized before leaving for the cloud; placeholders restored in the response |
| `confidential` | Sent only to `local_fallback_url`. If none is configured, the gateway returns **403** (fail closed) |

The effective level is the maximum of the configured default, the `X-LDG-Sensitivity` header, and the sensitivity of any matched detector or rule. A header can raise the level but cannot lower it. Built-in detectors: API keys (`confidential`), email addresses, mainland China mobile numbers, international phone numbers, and IPv4 addresses (`internal`).

## 本地访问保护 / Local access protection

- Binds to loopback only unless explicitly opted in.
- Requests carrying an `Origin` header (browsers) are rejected with 403, as are CORS preflight `OPTIONS` requests.
- Requests whose `Host` header is not a loopback name/address (or, with the non-loopback opt-in, the bound address) are rejected, which blocks DNS rebinding.
- Chunked request bodies are accepted; a negative or invalid `Content-Length` is rejected with 400.

## CLI

`llm-data-guard` and `ldg` are equivalent. `rules list`, `rules add`, `audit`, `canary list`, `canary create` and `canary probe` mask secret values and tokens by default. `--reveal` prints them in full and is meant only for a person at their own terminal.

```text
ldg [--config PATH] start [--host H] [--port P] [--quiet] [--allow-non-loopback]
ldg status [--host H] [--port P]
ldg audit [--limit N] [--reveal]
ldg rules list [--reveal]
ldg rules add [VALUE] [--from-file PATH] [--regex] [--sensitivity public|internal|confidential] [--name NAME]
ldg rules remove RULE_ID
ldg canary create [--project P] [--session S] [--reveal]
ldg canary list [--reveal]
ldg canary probe [TEXT] [--file PATH] [--reveal]   # exit 1 if a known canary is found
ldg notary verify                              # exit 1 if the chain is broken
ldg notary list [--limit N]
ldg notary export ENTRY_ID [-o proof.json]
ldg notary verify-proof proof.json [--payload-file request.json]
ldg check-integrity PROMPT_FILE RESPONSE_FILE  # exit 1 on INTEGRITY_WARNING
```

## 客户端接入 / Client setup

**Claude Code**

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
claude
```

**Codex**

Codex works through a custom model provider that uses the Responses API with an API key. In `~/.codex/config.toml`:

```toml
model_provider = "ldg"

[model_providers.ldg]
name = "llm-data-guard"
base_url = "http://127.0.0.1:8787/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
```

Clients that authenticate with a subscription login (for example ChatGPT sign-in in Codex, or Claude subscription login) may not work through a custom base URL.

**OpenAI SDK**

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

**Cursor and other hosted editors**

Hosted editors whose model requests originate on the vendor's servers cannot reach a gateway on your loopback interface, so their model traffic cannot be routed through `llm-data-guard`. The companion Skill itself can still be installed in Cursor.

These clients have been exercised against local mock upstreams in the test suite only; real Claude Code and Codex installations were not tested.

Optional request headers:

- `X-LDG-Sensitivity: public|internal|confidential` may raise the sensitivity, never lower it below the configured default or detected level.
- `X-LDG-Project` and `X-LDG-Session` select which canary is used (stored locally; not embedded in the token).
- `X-LDG-Integrity: strict` enables strict record-count comparison in the integrity check.

Response headers: `X-LDG-Request-Id`, `X-LDG-Notary-Id`, `X-LDG-Payload-SHA256`, `X-LDG-Sensitivity`, `X-LDG-Route`, `X-LDG-Redactions`, `X-LDG-Integrity-Status`.

## Skill 安装 / Skill installation

The Skill lives in [`skills/llm-data-guard/SKILL.md`](skills/llm-data-guard/SKILL.md).

```bash
cp -r skills/llm-data-guard ~/.claude/skills/            # Claude Code
cp -r skills/llm-data-guard ~/.codex/skills/             # Codex
cp -r skills/llm-data-guard .cursor/skills/              # Cursor (project)
cp -r skills/llm-data-guard ~/.config/opencode/skills/   # OpenCode
```

Claude Code can also install it as a plugin from this repository's marketplace (`.claude-plugin/marketplace.json`):

```text
/plugin marketplace add bingqiangfan1-collab/llm-data-guard
/plugin install llm-data-guard@llm-data-guard
```

## 安全边界与局限 / Security boundary and limitations

- **网关是硬边界，Skill 不是。** The proxy enforces policy in a separate process. The Skill is instructions for a model and only helps operate the gateway.
- Only clients configured to use the gateway are covered. A program that connects to the provider directly bypasses it.
- The gateway binds to loopback by default. Do not expose it to a network without adding your own authentication and TLS.
- Streaming is supported by buffering: the gateway waits for the full upstream response, restores and checks it, then emits SSE events. Clients see the first event only after the upstream response is complete.
- Redaction only catches configured rules and built-in patterns. Secrets in unusual formats, paraphrases, or content in images are not detected. Tool schemas are deliberately left untouched, so a secret written into a schema description is not redacted.
- Placeholder restoration depends on the model echoing the placeholder unchanged. If the model rewrites or splits a placeholder, the original value cannot be restored.
- Placeholders are reversible only inside the gateway process for that request; the mapping is not written to disk.
- Canaries are random trace markers injected as a short system note on cloud routes. They show that marked content appeared somewhere; they do not identify the party responsible. Markers echoed by the model are stripped from responses.
- The hash chain detects modification, deletion, or reordering of local ledger entries, and the JSONL mirror is cross-checked. Someone who can rewrite both the database and the JSONL and recompute every later hash can forge history; export proofs elsewhere or configure an RFC 3161 TSA if you need stronger evidence. The optional TSA helper stores the timestamp response but does not verify the TSA signature; verify it with a tool such as `openssl ts -verify`.
- Integrity checking is heuristic. It warns through `X-LDG-Integrity-Status` and the audit log. It does not block.
- The audit log stores metadata, hashes, and counts, not request bodies or record identifiers.
- Local administrator access to the machine can read or modify the gateway's files.
