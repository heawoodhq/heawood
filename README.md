# Heawood

Find attack paths in your cloud accounts from your terminal. AWS is the first
provider; the [architecture](docs/architecture.md) leaves room for others.

**Status: early development. Nothing is usable yet.**

## Principles

- Read-only: Heawood never changes your cloud accounts.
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
