# Heawood

Find attack paths in your cloud accounts from your terminal. AWS is the first
provider; the [architecture](docs/architecture.md) leaves room for others.

**Status: alpha. Supports AWS today.**

## Principles

- Read-only: Heawood never changes your cloud accounts.
- It never reads secret values or object contents.

## What leaves your machine

Heawood has no service of its own and no telemetry.

| When | What is sent, and to whom |
|---|---|
| `sync` | Calls to the AWS APIs, with your credentials. They only describe, list and get configuration |
| `audit`, `diff`, `dashboard` | Nothing |
| `hook`, `mcp` | Nothing by Heawood. But the agent that asked sends the answer to its model: resource names, the path, the finding and the advice |
| `diff` or the hook on a saved Terraform plan | `terraform show` runs your providers, as `terraform apply` would |

The snapshot in `~/.heawood/state.db` describes your account, including its
policies. Treat it as sensitive, and delete it when you don't need it.

## Install

```bash
brew install heawoodhq/tap/heawood
```

Or, on macOS or Linux without Homebrew:

```bash
curl -fsSL https://www.heawoodhq.com/install.sh | sh
```

The script checks the download against the release's checksums and installs to
`~/.local/bin`. To build it yourself, see [Build](#build).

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

To read the results in a browser, or to share them:

```bash
heawood dashboard                  # http://127.0.0.1:7676, this machine only
heawood audit --html report.html   # one file that fetches nothing
```

The dashboard has no sign-in, so it listens on `127.0.0.1` only. The report file
describes your account: share it as you would the snapshot.

Heawood keeps one snapshot: each `sync` replaces the last, and no history of
findings is stored.

## Check a change before you make it

```bash
terraform plan -out tfplan && terraform show -json tfplan > tfplan.json
heawood diff --plan tfplan.json   # only what the plan would newly open
heawood diff -- aws ec2 authorize-security-group-ingress --group-id sg-0123 --port 22 --cidr 0.0.0.0/0
```

## Stop a coding agent before it opens something

`heawood hook claude-code` checks each command Claude Code is about to run. Put
this in `~/.claude/settings.json` (or a project's `.claude/settings.json`), after
`heawood sync`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "heawood hook claude-code", "timeout": 60, "onFailure": "block" }
        ]
      }
    ]
  }
}
```

`onFailure` needs Claude Code 2.1.295 or later. Without it, a hook that crashes
or times out lets the command run.

| The command | What the hook does |
|---|---|
| Does not change anything in AWS, such as `ls` or `aws s3 ls` | Nothing: your usual permissions apply |
| A checked change that opens nothing | Nothing, unless the snapshot is over 24 hours old (`--max-age`), then it asks |
| Opens a path to data, or adds a high or critical finding | Denies, showing the path and what to do instead |
| Adds only a smaller finding | Asks you |
| A change it does not model, or with a part only the shell knows, such as `$ROLE` | Asks you |
| There is no snapshot, or the check itself fails | Asks you |
| `terraform apply` with a saved plan, on its own | Checks the plan with `terraform show -json` |
| `terraform apply` without one, or after other commands in the same line | Denies, saying to plan first |
| `terraform destroy` | Asks you |
| A change run through another program, such as `aws-vault exec prod -- aws …` | Asks you |

In a Terraform plan, some values are not known until it is applied, such as a
bucket policy written with the ARN of a new bucket. When one of those could open
a path, it is listed as not checked, and the hook asks you.

It never approves a command. It looks at these AWS commands: security group
ingress, instance groups, metadata options and profiles; IAM role and user
policies and trust; bucket policy, ACL and public access blocks; publicly
accessible databases; Lambda URLs and permissions.

### Other agents, over MCP

`heawood mcp` serves one tool, `check_blast_radius`, to any MCP client. It takes
a command an agent is about to run, or the name of a resource to see what it can
reach. With Claude Code:

```bash
claude mcp add heawood -- heawood mcp
```

Unlike the hook, this only helps when the agent chooses to ask. What the tool
returns goes to the client's model.

### Guard policies

Prepare a local guard policy for coding agents. These commands work offline and
never read cloud accounts:

```bash
heawood guard init                         # write heawood.yaml without replacing it
heawood policy validate --policy heawood.yaml
heawood policy list                        # embedded rules and risk mappings
heawood guard doctor --policy heawood.yaml
heawood guard serve --policy heawood.yaml  # JSON-RPC v1 over stdio
heawood eval --pack heawood/owasp-llm-2026 --offline  # fixture coverage
```

Guard state lives in `~/.heawood/guard.db`, separate from the AWS snapshot, and
is readable only by you.

### It is a guardrail, not a security boundary

A source counts as the internet when it is a public block of /8 or wider (/16 for
IPv6). A rule that lists many narrower blocks is not caught.

The hook can be bypassed. It reads the command line only: it does not see what a
script, a Makefile, an SDK program or another tool does, and it cannot tell that
`--profile` points at a different account from the one in the snapshot. It is
there to catch mistakes. To limit what an agent can do, limit its AWS
credentials.

### What is sent where

The check runs on your machine and calls nothing. But what the hook says when it
denies or asks is shown to Claude Code, which sends it to its model: the names of
the resources on the path, the finding, and the advice.

## In a pull request

The action reads the account with the AWS credentials of the job, which need only
read access, then reports what the plan would newly expose. Get the credentials
with OpenID Connect rather than a stored key.

```yaml
permissions:
  contents: read
  id-token: write          # to get AWS credentials
  security-events: write   # to upload the report

steps:
  - uses: actions/checkout@v7
  - uses: aws-actions/configure-aws-credentials@v4
    with:
      role-to-assume: arn:aws:iam::123456789012:role/heawood-read
      aws-region: us-east-1
  # terraform init, then:
  - run: terraform plan -out=tfplan && terraform show -json tfplan > tfplan.json
  - uses: heawoodhq/heawood@main
    with:
      plan: tfplan.json
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: heawood.sarif
```

A plan file can contain secrets. Don't upload it as an artifact.

## Build

Build the CLI without CGO:

```bash
CGO_ENABLED=0 go build ./cmd/heawood
```

Run the same checks as CI and release:

```bash
factory/run check
factory/run check --race
factory/run check --website
```

The checks write logs and a summary to `dist/check`. They continue after a
failure, exit non-zero if any check failed, and keep the reports for review.
Use `--reports DIR` to write them somewhere else. The website check may need
network access.

Before you commit, turn on the git hooks. They stop a commit or a push that holds a secret, a real AWS account ID or
details of your machine:

```bash
git config core.hooksPath .githooks
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
