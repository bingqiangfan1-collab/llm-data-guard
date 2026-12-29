---
name: llm-data-guard
description: Manage the local llm-data-guard supervision gateway that sits between AI coding agents and cloud LLM APIs. Use when the user wants to check gateway status, inspect outbound audit logs, add or remove redaction rules, export or verify hash-chain notarization proofs, create or probe canary watermarks, or check model output for silently deleted rows, records, or sequences.
license: Apache-2.0
---

# llm-data-guard

## Security boundary (read first)

The hard boundary is the **independent local proxy**, not this Skill.

- The proxy (`llm-data-guard start`, default `http://127.0.0.1:8787`) runs as its own process, outside the model. Clients send requests to it instead of directly to the provider. Before anything leaves the machine it notarizes the raw request, classifies sensitivity, enforces the egress allowlist, redacts sensitive values, injects a canary, and after the response restores placeholders and checks integrity.
- This Skill is only the **management interface**. It tells an agent which local CLI commands are safe to run for the user. A Skill is text interpreted by the model, so it cannot itself stop data from leaving the machine, and it must never be treated as the enforcement layer.
- The agent using this Skill should not edit `~/.llm-data-guard/config.json`, `guard.db`, or `notary.jsonl` directly, and should not point clients around the proxy.

## Handling secrets (read before running commands)

- Never ask the user to type a confidential term, key, or other secret into the chat. Ask them to add confidential terms themselves in their own terminal, for example `ldg rules add --from-file ~/secret-terms.txt` or `ldg rules add` with the value typed there.
- Never use `--reveal`. It prints unmasked rule values and canary tokens and is only for the user at their own terminal. Agents must use the default masked output.
- Weakening protection, such as removing a rule (`ldg rules remove <id>`), requires the user's explicit confirmation for that specific change before you run it.
- Do not paste audit output, config contents, or proof files into external services.

## Requirements

- Python 3.10+ and the `llm-data-guard` package installed from the repository: `pipx install git+https://github.com/bingqiangfan1-collab/llm-data-guard`, or `git clone https://github.com/bingqiangfan1-collab/llm-data-guard && cd llm-data-guard && pip install .`. No third-party runtime dependencies.
- The gateway running locally: `llm-data-guard start`.

`ldg` is an alias of `llm-data-guard`.

## Safe management commands

| Task | Command |
| --- | --- |
| Check whether the gateway is running and the ledger is intact | `ldg status` |
| Show recent outbound audit records (canary tokens masked) | `ldg audit --limit 20` |
| List redaction rules with ids (values masked) | `ldg rules list` |
| Add a non-confidential term the user already shared | `ldg rules add "term" --sensitivity internal` |
| Add rules from a file prepared by the user | `ldg rules add --from-file terms.txt --sensitivity confidential` |
| Add a regex rule | `ldg rules add "PRJ-\d{4}" --regex --sensitivity internal --name project-code` |
| Remove a rule by id (only after explicit user confirmation) | `ldg rules remove t2` |
| Create a canary (token masked) | `ldg canary create --project my-project --session s1` |
| List canaries (tokens masked) | `ldg canary list` |
| Probe text or a file for leaked canaries (exit 1 if found) | `ldg canary probe "text"` or `ldg canary probe --file leak.txt` |
| Verify the notarization hash chain (exit 1 if broken) | `ldg notary verify` |
| Export a proof bundle | `ldg notary export 12 -o proof-12.json` |
| Verify an exported proof offline | `ldg notary verify-proof proof-12.json --payload-file request.json` |
| Check output for silently deleted rows/IDs (exit 1 on warning) | `ldg check-integrity prompt.txt response.txt` |

Rule changes are picked up by the running gateway on the next request. If the config file becomes unreadable, the gateway keeps the last successfully loaded rules.

Sensitivity labels: `public`, `internal`, `confidential`. A custom rule tagged `confidential` makes any request containing that term confidential.

## Pointing clients at the gateway

Start the gateway first: `llm-data-guard start`.

**Claude Code**

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
claude
```

**Codex**

Codex works through a custom model provider that uses the Responses API with an API key, configured in `~/.codex/config.toml`:

```toml
model_provider = "ldg"

[model_providers.ldg]
name = "llm-data-guard"
base_url = "http://127.0.0.1:8787/v1"
wire_api = "responses"
env_key = "OPENAI_API_KEY"
```

Clients that use a subscription login rather than an API key may not work through a custom base URL.

**OpenAI SDK**

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

**Cursor and other hosted editors**

Hosted editors whose model requests originate on the vendor's servers cannot reach a loopback gateway, so do not tell the user that a Cursor model override can point at `127.0.0.1`. This Skill itself can still be installed in Cursor to manage a gateway used by local clients.

Streaming requests (`stream: true`) are supported. Real Claude Code and Codex installations have not been tested by this project; behavior is verified against mock upstreams.

Optional request headers:

- `X-LDG-Sensitivity: public|internal|confidential` may raise the sensitivity, never lower it below the configured default or detected level.
- `X-LDG-Project` and `X-LDG-Session` select which canary is used.
- `X-LDG-Integrity: strict` enables strict record-count comparison.

Response headers: `X-LDG-Request-Id`, `X-LDG-Notary-Id`, `X-LDG-Payload-SHA256`, `X-LDG-Sensitivity`, `X-LDG-Route`, `X-LDG-Redactions`, `X-LDG-Integrity-Status`.

## Installing this Skill

Copy the `skills/llm-data-guard` directory into the agent's skills folder:

- Claude Code: `~/.claude/skills/llm-data-guard/`
- Codex: `~/.codex/skills/llm-data-guard/`
- Cursor: `.cursor/skills/llm-data-guard/` in the project
- OpenCode: `~/.config/opencode/skills/llm-data-guard/`

## Limits to tell the user honestly

- Only traffic explicitly pointed at the gateway is supervised. Apps that ignore the base URL are not covered.
- Streaming is supported by buffering the full upstream response, restoring and checking it, then emitting SSE events, so output starts only after the upstream response is complete.
- Redaction covers configured terms/regexes and built-in detectors (API keys, emails, phone numbers, IPv4). It cannot recognize every secret or every paraphrase.
- Canaries show that content carrying the marker appeared somewhere; they do not prove who leaked it.
- The hash chain detects later modification of local records. It is not a legal timestamp unless an external RFC 3161 TSA is configured, and the TSA signature itself must be checked with an external tool.
- Integrity checking is heuristic and warns; it does not block.
- `confidential` requests are refused (HTTP 403) unless `local_fallback_url` is configured.
