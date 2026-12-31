# Heawood: notes for coding agents

Heawood is a command line tool in Go that finds attack paths in cloud accounts.
AWS is the first provider. Read [docs/architecture.md](docs/architecture.md)
before you change how packages depend on each other.

The website and the docs are in `website/`, which has its own
[AGENTS.md](website/AGENTS.md).

## Build and test

```bash
CGO_ENABLED=0 go build ./cmd/heawood   # must build without CGO
go test ./...
go vet ./...
gofmt -l .                             # must print nothing
```

CI runs the same four checks. Tests need no network and no cloud account.

For the website:

```bash
cd website && npm ci
npm run dev
npm run types:check && npm run build
```

## Where code goes

| What | Where |
|---|---|
| Commands, flags, terminal output | `cmd/heawood` |
| Graph, paths, storage, diffs, reports, checking an agent's command | `pkg/graph`, `pkg/store`, `pkg/diff`, `pkg/render`, `pkg/agent` |
| What a finding is | `pkg/rules` |
| Everything about AWS, including its `HW-` rules | `pkg/providers/aws` |
| Calls that read an AWS account | `pkg/providers/aws/collect` |

## Rules that matter

- **Heawood only reads.** Call only describe, list and get operations. Heawood
  suggests fixes and never applies them.
- **Never read secret values, object contents** or other data that customers store.
- **The core works for any cloud.** Code outside `pkg/providers` and `cmd` never
  imports a provider or a cloud SDK. A test enforces this.
- **A failed read never fails the whole sync.** Report it as a `cloud.Limitation`
  and carry on.
- **Say what could not be checked.** When the effect of a change can't be worked
  out, report it as unchecked. Never treat it as safe.
- **No telemetry.** The only network calls are to the user's own cloud, during
  `sync`. `terraform show` may run the user's Terraform providers.
- **Keep rule IDs and resource IDs stable.** A finding is identified by the two
  together.
- **Test against fixtures, not a real account.** Don't run `heawood sync` or cloud
  commands unless the user asks and names the account.
- **No real account data in the repo.** Use the example account IDs listed in
  `scripts/leak-scan`, such as `123456789012`.

## Conventions

- Use the standard library where it is enough. Ask before adding a dependency.
- Tests use the `testing` package only, with no testify or mocking library.
- Settings are flags: no config file and no viper.
- Commands return errors from `RunE` and write to `cmd.OutOrStdout()`. Only `main`
  calls `os.Exit`. The exit codes are in
  `website/content/docs/reference/exit-codes.mdx`.
- Write comments, messages and docs in short, plain sentences.

## When you change something

- **What is read or found:** golden files are in `testdata/`. Rewrite them with the
  command below, review the diff, and say in the commit why it changed.

  ```bash
  go test ./pkg/providers/aws ./pkg/providers/aws/collect -update
  ```

- **A rule:** list it in `website/content/docs/reference/rules.mdx`, and test it.
- **A command, flag or output:** update its page in `website/content/docs/commands`,
  and the README if it is described there.

## Skills

Go skills are in [.agents/skills](.agents/skills/README.md). Load the one that fits
the task. They are general advice: where they differ from this file, follow this
file.

## Git

- `main` is protected. Work on a branch and open a pull request.
- Turn on the hooks once. They block secrets, real account IDs and details of your
  machine. Never skip them with `--no-verify`.

  ```bash
  git config core.hooksPath .githooks
  ```

- Commit, push or publish a release only when the user asks.
