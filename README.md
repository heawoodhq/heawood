# Heawood

Find attack paths in your AWS account from your terminal.

**Status: early development. Nothing is usable yet.**

## Principles

- Read-only: Heawood never changes your AWS account.
- It never reads secret values or object contents.

## Build

```bash
CGO_ENABLED=0 go build ./cmd/heawood
```

```bash
go test ./...
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
