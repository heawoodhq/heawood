# Guard contracts v1

Frozen wire contract for the Heawood guard JSON-RPC engine. Every implementation
uses these schemas and fixtures. The contract runner checks them without
importing evaluator internals.

## Supported versions

| Item | Version |
| -- | -- |
| Protocol major | 1 |
| Protocol minor | 0, 1 |
| JSON Schema | draft 2020-12 |
| Fixture corpus | v1.0, with v1.1 additions |

Schema IDs use the stable base `https://www.heawoodhq.com/contracts/v1/`.
References are relative and resolve offline from this directory.

| File | Schema ID | Contents |
| -- | -- | -- |
| `rpc.schema.json` | `https://www.heawoodhq.com/contracts/v1/rpc.schema.json` | Request and reply envelopes, method union, initialize, outcome and shutdown |
| `events.schema.json` | `https://www.heawoodhq.com/contracts/v1/events.schema.json` | Stage-specific evaluate parameters |
| `decisions.schema.json` | `https://www.heawoodhq.com/contracts/v1/decisions.schema.json` | Verdict-specific evaluate results |
| `errors.schema.json` | `https://www.heawoodhq.com/contracts/v1/errors.schema.json` | Stable error codes, messages and retryability |

## Wire rules checked beyond schema validation

The schemas describe valid JSON objects. The contract runner also enforces the
rules that JSON Schema cannot express alone:

- One UTF-8 object per LF, at most 1,048,576 bytes excluding the LF.
- No BOM, invalid UTF-8, unpaired surrogate escapes or duplicate object keys at
  any level. Duplicate keys are rejected while scanning raw bytes before decode.
- Maximum nesting depth 32. Integers stay within ±9007199254740991.
- No batches, notifications, numeric IDs, unknown fields or trailing tokens.
- Successful replies are validated against the method of the original pending
  request and carry the same ID.
- Field pointers are distinct and non-overlapping. Replacement pointers refer to
  supplied free-text fields and appear at most once. `redact` is only valid on
  `before_transfer` and `request_approval` only on `before_tool`.
- Result `rule_ids` and `risk_ids` are sorted and unique.
- Adapter names and versions are at most 128 UTF-8 bytes. Registry keys are at
  most 256 UTF-8 bytes.

Closed unions reject unknown properties. Optional `extensions` objects exist
only where documented and use namespaced keys such as `example.com/feature`.
Security-relevant behavior is negotiated explicitly, never inferred from an
extension.

Minor 1 adds optional trusted facts: `protected_markers` on `before_transfer`
and `provenance` on `before_tool`. A v1.0 session that did not negotiate minor 1
rejects requests carrying these fields.

## Compatibility rules

- A minor version may add optional metadata or negotiated features.
- A major version is required for changed defaults, narrower limits, mandatory
  fields, changed meanings or new verdicts.
- Clients ignore additive non-semantic result metadata and reject unknown
  decisions, coverage values, required features and malformed replacements.
- Schema changes are not enough for behavior changes. Add executable fixtures
  and keep the previous fixtures and expected outcomes permanent.
- Never edit or delete a published v1.0 fixture to make a change pass. Add a new
  case or bump the contract version.

## Fixtures

Each directory under `fixtures/positive/` contains `case.json`, `request.jsonl`
and `response.jsonl`. Request and response lines pair in order. Every request and
reply must pass framing, schema and semantic checks. Error replies are valid
output frames and must use the fixed codes and messages from
`errors.schema.json`.

Negative fixtures contain raw bytes:

```json
{
  "case_id": "duplicate-keys",
  "description": "Duplicate object keys are rejected before decoding.",
  "role": "request",
  "input": "request.jsonl",
  "failure": { "stage": "frame", "code": "frame_duplicate_key" }
}
```

- `role` is `request` or `response`.
- `failure.stage` is `frame`, `protocol`, `schema` or `semantic`.
- `failure.code` names the exact rejection category.
- A request fixture may include `response.jsonl` with the expected protocol
  error frame. The runner validates that frame against the error schema.
- A response fixture includes `request.jsonl` to pair the reply with its
  original pending method.

Scenarios under `scenarios/` hold ordered and concurrent cases:

```json
{
  "case_id": "support-denied-delete",
  "profile": "fixture-v1",
  "transport": "stdio",
  "requests": ["init.jsonl", "delete.jsonl"],
  "expected": {
    "decision": "block",
    "coverage": "checked",
    "rule_ids": ["HW-TOOL-01"],
    "reason_code": "TOOL_NOT_PERMITTED",
    "tool_dispatches": 0
  }
}
```

Payload files contain raw complete request frames. Time, synthetic identities,
profile and policy revision stay fixed. The first request is `initialize`, RPC
IDs are unique within the scenario, and nothing follows `shutdown`. Use
`decisions` instead of `decision` when a concurrent case expects more than one
evaluate result.

## Running the corpus

```bash
go test ./internal/contracttest
```

The runner validates the schemas themselves, then every positive, negative and
scenario case. It also checks that a valid error reply exists for every code.
Unknown or skipped cases fail the run rather than reporting as passing.

## Changelog

### v1.1 — 2027-01-01

Adds optional trusted facts for runtime OWASP rules: `protected_markers` on
`before_transfer` and `provenance` on `before_tool`, with positive and negative
wire fixtures. The v1.0 corpus remains unchanged.

### v1.0 — 2026-12-31

Initial corpus for HEA-44: JSON-RPC v1 schemas, positive and negative wire and
lifecycle fixtures, expected protocol error frames for every error code, and
ordered state and concurrency scenarios.
