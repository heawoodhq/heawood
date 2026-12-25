# Heawood

Find attack paths in your cloud accounts from your terminal. AWS is the first
provider; the [architecture](docs/architecture.md) leaves room for others.

**Status: early development. Nothing is usable yet.**

## Principles

- Read-only: Heawood never changes your cloud accounts.
- It never reads secret values or object contents.

## Read an account

```bash
heawood sync --profile my-profile
```

This saves a snapshot to `~/.heawood/state.db`, readable only by you. Sign in
with a read-only role. `--region` limits what is read.

## Build

```bash
CGO_ENABLED=0 go build ./cmd/heawood
```

```bash
go test ./...
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
