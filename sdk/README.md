# Guard protocol smoke clients

Thin Python and TypeScript clients exercise the JSON-RPC v1 stdio worker
lifecycle. They run the shared fixtures in `contracts/v1/scenarios` against a
heawood executable and cover out-of-order replies, malformed output, a dead
worker, timeouts, slow readers, large frames and worker cleanup.

The scripts also replay the live-event OWASP fixtures from
`fixtures/guard/owasp-llm-2026`; offline review/evaluation fixtures run through
`internal/guard/eval`.

The Python client uses only the standard library. The TypeScript client targets
Node 22 or newer and uses type stripping without extra packages.

```bash
python3 sdk/python/tests/smoke.py \
  --binary ./heawood \
  --policy contracts/v1/fixture-v1.policy.yaml \
  --contracts contracts/v1

node --experimental-strip-types sdk/typescript/tests/smoke.ts \
  --binary ./heawood \
  --policy contracts/v1/fixture-v1.policy.yaml \
  --contracts contracts/v1
```

The Go black-box runner accepts any executable path:

```bash
go run ./cmd/guardtest --binary /path/to/heawood --contracts contracts/v1
```
