# Heawood factory

In Codex, OpenCode, Claude Code or Antigravity, give the agent this prompt
from a Heawood checkout. Replace 53 with your ticket number.

> Run `factory/run 53` and follow the workflow it prints.

For a dry run use `factory/run 53 --plan` in that prompt. The shell command
only prints the ticket and instructions. The coding agent reads Linear,
edits files and runs checks. Connect Linear with issue and comment write
access for live runs.
An exported issue supports read-only planning.
Keep private exports outside Git.

If the harness discovers repo skills, ask it to “Use factory for HEA-53.”
The shared skill lives in [SKILL.md](skills/factory/SKILL.md) and is linked
from `.agents/skills` and through `.claude/skills`. If discovery or symlinks
are unavailable, use the prompt above or point directly to that file.

## Live runs

A live run authorizes the coordinating agent to update the selected Linear
issue. Use a plan-only request for a read-only assessment.

1. A planner checks requirements, dependencies and the base revision.
   The HEA-47 pilot waits for HEA-53 to land.
2. The coordinator moves ready work to In Progress. The implementer works
   on a branch. Ambiguity, architecture, dependencies and security decisions
   go to a human when unresolved.
3. A reviewer checks the patch against the ticket. The implementer has up
   to two repair rounds. A single-agent harness runs these roles in sequence.
4. The coordinator posts sanitized results. Failed or unchecked work stays
   In Progress. Verified work moves to In Review for a human to inspect.
5. The agent stops before committing, pushing or opening a PR. When ready,
   link the PR to the issue so Linear can mark it Done on merge.

The harness performs these actions through its tools. The shell launcher
does not write to Linear, manage credentials or run a background service.

## Local checks

- `factory/run check` runs the four Go CI checks and stops at the first
  failure. Building all packages checks the CLI without replacing ./heawood.
- `factory/run check --website` also reinstalls website dependencies and
  runs type checks and the production build. It may need network access.
- `sh factory/test.sh` checks the launcher with stub tools.

A passing command covers only these checks. The agent must also demonstrate
each ticket-specific requirement and report gaps. The workflow guides the
agent. Permissions and isolation depend on your harness and Git settings.

## Design

Keep policy in AGENTS.md and the workflow in one skill. The runner does
no scheduling, credential management or publication. Use GitHub Actions
for repeatable remote checks and keep final approval with the maintainer.

The bounded repair loop and separate review step follow
[Pulumi's seven rules](https://www.pulumi.com/blog/seven-rules-ai-native-software-factory/).
Ticket intake, isolated changes and evidence at handoff follow
[Encore's architecture](https://encore.dev/articles/ai-software-factory-architecture).
For a pilot, record reviewer minutes and repair rounds alongside each
accepted change. Use repeated failures to decide which checks to automate.
