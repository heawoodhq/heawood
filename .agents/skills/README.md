# Skills

Instructions that coding agents load when a task needs them. Each folder holds a
`SKILL.md` with a `name` and a `description`.

| Tool | Reads |
|---|---|
| opencode, Codex | `.agents/skills` |
| Claude Code | `.claude/skills`, a link to this folder |

For another tool, link its skills folder here instead of copying the files.

## What is here

| Skill | Used here for |
|---|---|
| [factory](../../factory/README.md) | work through one Heawood Linear ticket |
| `golang-spf13-cobra` | the commands in `cmd/heawood` |
| `golang-testing` | table tests, golden files, benchmarks |
| `golang-error-handling` | wrapping and joining errors, such as from partial reads |
| `golang-concurrency` | reading regions in parallel |
| `golang-security` | running commands, SQL, HTML output, the local server |

These are general advice. [AGENTS.md](../../AGENTS.md) wins where they differ.

## Where they come from

The Go skills come from [samber/cc-skills-golang](https://github.com/samber/cc-skills-golang) at commit
`545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf`, under the MIT licence in each folder.
Two things were taken out:

- `allowed-tools`, which would let a skill run commands such as `git` without
  asking you
- `evals`, the author's own tests of the skill

To update one, copy it again from a newer commit, read the changes, take out the
same two things, and change the commit above.

Add a skill only when this project needs it: the name and description of each one
are loaded into every session.
