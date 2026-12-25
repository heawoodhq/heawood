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

## See what is wrong

```bash
heawood audit              # findings, each with its attack path and a fix
heawood audit --agents     # what each AI agent can reach
heawood audit --json --fail-on critical
```

`audit` works offline, from the snapshot.

## Check a change before you make it

```bash
terraform plan -out tfplan && terraform show -json tfplan > tfplan.json
heawood diff --plan tfplan.json   # only what the plan would newly open
heawood diff -- aws ec2 authorize-security-group-ingress --group-id sg-0123 --port 22 --cidr 0.0.0.0/0
```

## Build

```bash
CGO_ENABLED=0 go build ./cmd/heawood
```

```bash
go test ./...
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
