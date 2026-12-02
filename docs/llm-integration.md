# LLM API Integration

Tracefall supports **API-key-only** OpenAI-compatible language model endpoints
(such as OpenAI, Gemini's OpenAI-compatible endpoint, OpenRouter, custom OpenAI-compatible routers, or
local Ollama / llama.cpp servers). OAuth / device-login flows and CLI
integrations are intentionally **not** supported.

## Role & Value-Add Policy

Language model assistance is strictly optional and limited to:

1. **Report narrative** (`POST /api/cases/{id}/enrich/narrative`)
2. **Supplementary AI forensic analysis / bounded case review** (`POST /api/cases/{id}/enrich/case-review` and bounded batch review)

AI output never creates or modifies deterministic findings, severities, or
evidence records, and is only kept/rendered when it contributes net-new insight
beyond deterministic findings (cross-finding attack-chain synthesis, timeline
coherence across artifacts, investigative gaps/blind spots, alternative benign vs
malicious hypotheses, or concrete next investigative steps).

- If deterministic findings already describe the evidence with no meaningful
  additional insight, the model is instructed to return `NO_ADDITIONAL_INSIGHT`.
- Mechanical post-validation (`internal/narrative/valueadd.go`) also drops
  single-finding redundant restatements (`redundant_restatement`).
- When the outcome is `no_additional_insight`, Tracefall omits the AI narrative
  appendix from the generated forensic report (no empty or filler prose) while
  recording the status cleanly in the API and UI.

## Mandatory Pseudonymization

Before any case facts are transmitted to an LLM endpoint:

- Hostnames, usernames, domains, email addresses, private/public IPs, SIDs,
  hashes, and user profile paths are replaced by stable reversible tokens
  (`[HOST_1]`, `[USER_1]`, `[DOMAIN_1]`, `[IP_PRIV_1]`, `[IP_PUB_1]`,
  `[SIDDOM_1]`, `[EMAIL_1]`, etc.) and recognized secrets are redacted.
- A fail-closed leak check (`internal/pseudonym` + `internal/narrative`) refuses
  to send the request if identifying text remains.
- Tokens are restored locally only after the model response passes citation,
  token, number, and value-add validation.
- External endpoints additionally require case egress level `pseudonymized` and
  explicit per-request analyst acknowledgement.

## Configuration & Precedence

### Environment variables (highest precedence, read-only UI)

| Variable | Meaning |
| --- | --- |
| `TRACEFALL_LLM_API_KEY` | Provider API key (never persisted, logged, or returned by the API) |
| `TRACEFALL_LLM_MODEL` | Model identifier (for example `gemini-4-neon`, `gpt-4o-mini`, `llama3.1`) |
| `TRACEFALL_LLM_BASE_URL` | OpenAI-compatible base URL (defaults to `https://api.openai.com/v1`) |
| `TRACEFALL_LLM_PROVIDER` | Optional: `""`, `"openai-compatible"`, or `"none"`. OAuth/CLI values are rejected. |
| `TRACEFALL_LLM_REASONING_EFFORT` | Optional: `""`, `"auto"` (model default), `"none"`, `"low"`, `"medium"`, `"high"`, or `"max"`. |

When any of `TRACEFALL_LLM_API_KEY`, `TRACEFALL_LLM_MODEL`,
`TRACEFALL_LLM_BASE_URL`, `TRACEFALL_LLM_REASONING_EFFORT`, or `TRACEFALL_LLM_PROVIDER=none` is set, the server
environment takes precedence over saved UI settings and **Settings → Integrations**
becomes read-only (`editable: false`, `source: "environment"`).

### Settings UI & Server Credential Storage

When not overridden by environment variables, an administrator can configure the
LLM endpoint in **Settings → Integrations → LLM API Integration**.

- Saved credentials are stored outside case databases and reports in
  `<dataDir>/.integrations/llm.json` with owner-only permissions (`0600` inside a
  `0700` directory). Symlinks are refused.
- Owner-only file permissions are **not encryption**: the OS user running
  Tracefall and server administrators can read the file, and server backups may
  retain removed credentials.
- API keys are never echoed in `GET` responses, error messages, logs, or reports.

## Administrative API

All endpoints require administrator privileges, CSRF/client headers, and
same-origin checks:

- `GET /api/admin/integrations/llm` — returns `{configured, source, editable, base_url, model, reasoning_effort, effective_reasoning_effort, destination, local}` (`Cache-Control: no-store`; never includes `api_key`).
- `PUT /api/admin/integrations/llm` — saves `{base_url, api_key, model, reasoning_effort}` (strict JSON, validates `http://`/`https://` URL without embedded credentials; omitting `api_key` on an already-saved config updates `base_url`/`model`/`reasoning_effort` while preserving the saved key).
- `DELETE /api/admin/integrations/llm` — removes saved LLM credentials from active memory and disk.
- `POST /api/admin/integrations/llm/models` — accepts optional `{base_url, api_key}` (falling back to active/saved credentials) and queries `GET /models`, returning `{models: [{id, default_reasoning_effort}]}` without echoing the API key.
- `POST /api/admin/integrations/llm/test` — requires `{"acknowledge": true}` and sends only a fixed synthetic prompt (`"Reply exactly TRACEFALL_TEST_OK. This is a synthetic Tracefall connection test. No case data is included."`) with zero case data.
