# LiteLLM Generic Guardrail API contract v1

Pinned HTTP contract between a LiteLLM proxy and the Heawood guard gateway. The
schemas are in `openapi.yaml`. Fixtures record scrubbed exchanges from the
pinned proxy.

## Pin

| Item | Value |
| -- | -- |
| Release | LiteLLM `1.108.36` (LTS), published 2026-12-30 |
| Release page | https://github.com/BerriAI/litellm/releases/tag/v1.108.36 |
| Upstream commit | https://github.com/BerriAI/litellm/tree/643b9d4c9c033f2130da43278fd579b7d2bf6a95 |
| Adapter source | https://github.com/BerriAI/litellm/blob/643b9d4c9c033f2130da43278fd579b7d2bf6a95/litellm/proxy/guardrails/guardrail_hooks/generic_guardrail_api/generic_guardrail_api.py |
| Request types | https://github.com/BerriAI/litellm/blob/643b9d4c9c033f2130da43278fd579b7d2bf6a95/litellm/types/proxy/guardrails/guardrail_hooks/generic_guardrail_api.py |
| Image | `ghcr.io/berriai/litellm:v1.108.36@sha256:d99a87ebbfc0499cd8b19dadb06a2d98b3489eb107953a953e71035f7a14fc73` |
| OCI index digest | `sha256:d99a87ebbfc0499cd8b19dadb06a2d98b3489eb107953a953e71035f7a14fc73` |
| Linux amd64 manifest | `sha256:7fd7b72f572c8e3d19e320371e0d7227d49bf3e19e6dbfd28071d4ca788a16c8` |
| Linux arm64 manifest | `sha256:731a4b47152a571e6d8b4edf92b46768ef076a263800867bef717099aa62ffa3` |
| License | MIT for code outside `enterprise/`; see upstream `LICENSE` and `enterprise/LICENSE` |
| API status | Generic Guardrail API is marked beta upstream |

The standard `litellm` image runs `generic_guardrail_api` with static
`guardrails` configuration without a license key or database. Team-submitted
guardrails use `POST /guardrails/register` and admin approval endpoints present
in the pinned source, but require a Prisma database, team-scoped keys and admin
review. That path was not exercised in this capture because no database was
configured. Verify edition entitlement and database migrations before claiming
team rollout.

## Endpoint and authentication

LiteLLM appends `/beta/litellm_basic_guardrail_api` to `api_base`. The pinned
adapter sends exactly one request per configured hook for a non-streaming check.

Captured outbound request headers from LiteLLM 1.108.36, with the configured
gateway credential replaced by a placeholder:

| Header | Captured value |
| -- | -- |
| `host` | deployment address, for example `heawood:8080` |
| `accept` | `*/*` |
| `accept-encoding` | `gzip, deflate` |
| `connection` | `keep-alive` |
| `user-agent` | `litellm/1.108.36` |
| `content-type` | `application/json` |
| `x-api-key` | configured `api_key`; fixture placeholder `placeholder-heawood-support-key` |
| `content-length` | exact compact JSON body length |

The gateway requires exactly one nonempty `x-api-key` header. It never accepts
a LiteLLM end-user key in its place. The proxy does not forward the client's
`Authorization` header value. Inside the body, `request_headers` contains
sanitized inbound headers: values for the pinned allowlist, `[present]` for
other header names, and no end-user credential values.

## Proxy configuration syntax

This syntax was accepted and exercised with the pinned image. The capture used
the top-level `guardrails` list from doc 12.

```yaml
model_list:
  - model_name: mock-model
    litellm_params:
      model: openai/mock-model
      api_base: http://stub-provider:4010/v1
      api_key: os.environ/STUB_PROVIDER_KEY

guardrails:
  - guardrail_name: heawood-support
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://heawood:8080
      api_key: os.environ/HEAWOOD_SUPPORT_KEY
      default_on: true
      fail_on_error: true
      unreachable_fallback: fail_closed
      num_retries: 0
      timeout: 6
```

Observed parameter behavior:

- `mode` accepts `[pre_call, post_call]`, `[pre_call]` and `[post_call]`.
- `default_on: true` runs on every request even when `guardrails` selects
  another named guardrail.
- `fail_on_error` defaults to true. `fail_on_error: false` passes through any
  guardrail failure, including HTTP 400 and invalid JSON.
- `unreachable_fallback: fail_closed` is the default. `fail_open` passes
  through connection failures and HTTP 502, 503 and 504 responses.
- `timeout` is in seconds; tested with 1 and 6. A timeout with
  `fail_on_error: true` closes the request; with `fail_on_error: false` it
  passes through.
- `num_retries: 0` is accepted. The captures show one call per hook.

## Request shape

The pinned adapter emits every field from `GenericGuardrailAPIRequest` on every
call. Absent optional values are JSON `null`, not omitted. `openapi.yaml` closes
the object and marks all 13 fields required.

Examples from the fixtures:

- `input_type` is `request` for pre_call and `response` for post_call.
- `texts` is the ordered list of string rows. Duplicate strings and empty
  strings are preserved in position.
- `structured_messages` carries OpenAI-style chat rows on pre_call and is `null`
  on post_call.
- `images`, `tools`, `tool_calls` are `null` for the supported text-only shape.
  They are populated for the unsupported shapes recorded in `fixtures/unsupported`.
- `request_data` is the extracted `user_api_key_*` metadata. With the master key
  capture it contains `user_api_key_hash: litellm_proxy_master_key` and
  `user_api_key_user_id: default_user_id`. Missing metadata fields are absent.
- `request_headers` contains the sanitized inbound headers.
- `litellm_version` is `1.108.36`.
- `additional_provider_specific_params` is `{}` when unset.
- `litellm_call_id`, `litellm_trace_id`, `request_headers`, `model` and
  `litellm_version` are untrusted correlation metadata, never authorization.

The gateway must ignore user-provided policy, exemptions, destinations and
identity. Team selection uses only the authenticated profile and the trusted
`request_data.user_api_key_team_id` for the pinned version.

## Decision responses and observed behavior

All policy decisions use HTTP 200 and the closed response union in
`openapi.yaml`.

| Decision | Pinned proxy behavior |
| -- | -- |
| `NONE` | Request and reply pass unchanged. Provider dispatches once. |
| `BLOCKED` on pre_call | Client gets HTTP 400 with `error.message` equal to `blocked_reason`. Provider dispatch count is zero. |
| `BLOCKED` on post_call | Provider dispatch count is one. Client gets HTTP 400 with `blocked_reason`; dispatch cannot be undone. |
| `GUARDRAIL_INTERVENED` on pre_call | `texts` replaces text rows by position. Unchanged, duplicate and empty rows keep their positions. Provider receives the replaced messages. |
| `GUARDRAIL_INTERVENED` on post_call | Assistant content delivered to the client is replaced. |

Blocked client error shape from the pinned proxy:

```json
{"error":{"message":"POLICY_DENIED","type":"invalid_request_error","param":null,"code":"400"}}
```

Blocked reason values are fixed by the Heawood contract: `POLICY_DENIED`,
`APPROVAL_REQUIRED`, `UNSUPPORTED_CONTENT` and `COVERAGE_REQUIRED`.

The legacy response field `text` is ignored by the pinned release. A response
must return the `texts` array for `GUARDRAIL_INTERVENED`.

## Failure semantics

Captured with `fail_on_error` and `unreachable_fallback` as noted. Provider
dispatch counts and client status are in the fixture `case.json` files.

| Guardrail failure | Settings | Client | Provider dispatches |
| -- | -- | -- | -- |
| HTTP 503 | `fail_closed` default | 500 | 0 |
| HTTP 503 | `unreachable_fallback: fail_open` | 200 | 1 |
| HTTP 400 | `fail_on_error: true` default | 500 | 0 |
| HTTP 400 | `fail_on_error: false` | 200 | 1 |
| HTTP 500 | `fail_on_error: true` | 500 | 0 |
| Connection refused | `fail_closed` | 500 | 0 |
| Connection refused | `fail_open` | 200 | 1 |
| Timeout | `fail_closed` | 500 | 0 |
| Timeout | `fail_on_error: false` | 200 | 1 |
| Invalid JSON response | `fail_closed` | 500 | 0 |
| Invalid JSON response | `fail_on_error: false` | 200 | 1 |

When a guardrail call fails and the proxy fails closed, the client error is
HTTP 500 with `type: internal_server_error` and a message beginning
`Generic Guardrail API failed:`. The pinned proxy includes underlying failure
detail in that message. Heawood non-2xx responses use the separate closed
`ErrorResponse` schema in `openapi.yaml`.

## Unsupported shapes

The v1 profile is text-only, synchronous and non-streaming. Captured evidence
for shapes that remain unsupported:

- **Tools and tool calls.** `tools`, `tool_calls` and tool-role messages are
  forwarded in structured messages. Tools are definitions, not executed
  actions. The text-only profile must return `BLOCKED` with
  `UNSUPPORTED_CONTENT`, never `NONE`.
- **Images and multimodal content.** `images` contains extracted data URLs and
  `structured_messages` carries content arrays. The text-only profile must block
  these shapes.
- **Streaming.** pre_call runs before dispatch: redaction changes the upstream
  provider request and a block returns HTTP 400 JSON with zero dispatches.
  post_call runs once at the end of the stream. With the default
  `streaming_transform_mode: block_only`, text rewrites are dropped and the
  client receives the original chunks. A post_call block arrives after all
  content chunks were delivered, followed by an error event and no `[DONE]`.
  Streaming is unsupported for mandatory protection; reject it at ingress until
  a pinned test proves safe buffering.
- **Extra response fields.** The pinned release accepts `images`, `tools`,
  `structured_messages` and `stream_holdback_chars` in responses. The v1
  text-only profile emits only `action`, `blocked_reason` and `texts`.
- **`during_call`.** The pinned adapter lists `during_call` in its supported
  hooks, but it is not used for mandatory input protection.

## Fixtures

`fixtures/` contains captured synthetic exchanges from the pinned image with a
stub guardrail server and a stub OpenAI-compatible provider. Synthetic cases
never use a live model key.

Each case directory contains:

| File | Contents |
| -- | -- |
| `case.json` | Case ID, description, guardrail config fragment, expected status, dispatch count, input types and actions |
| `client_request.json` | Request sent to `POST /v1/chat/completions`, with placeholder master key |
| `guardrail_exchanges.json` | Requests LiteLLM sent to the gateway and the stub responses it received, including headers |
| `provider_requests.json` | Requests that reached the stub provider, showing actual writeback or zero dispatch |
| `client_response.json` | Client-visible status, selected stable LiteLLM headers and the response body or SSE stream |

Captured values are scrubbed and stabilized:

- `x-api-key` is `placeholder-heawood-support-key`; client authorization is
  `Bearer placeholder-master-key`.
- Generated `litellm_call_id` and `litellm_trace_id` values are fixed synthetic
  UUIDs, keeping their length and call-trace relationship.
- Dates, durations and unstable response headers are omitted. Streamed chunk
  `created` values are fixed.
- Error messages have volatile memory addresses and elapsed times replaced.
- Harness path prefixes are removed so the gateway path is always
  `/beta/litellm_basic_guardrail_api`.
- `request_headers` still contains synthetic local host ports and the synthetic
  canary header value `[present]`.
