# Architecture

The core knows about a graph of resources and identities. Each cloud provider
reads its own accounts and turns them into that graph.

```
pkg/cloud            names shared by every cloud: Name, Limitation
pkg/provider         the Provider interface every cloud implements
pkg/graph            nodes, edges and path search
pkg/store            saves and loads the graph
pkg/diff, pkg/rules, pkg/render, pkg/agent    work on the graph only
pkg/providers/aws/   the AWS Provider
    inventory        what was read from an AWS account
    collect          read-only calls that fill the inventory
    iam              AWS policy evaluation and role assumption
```

## Rules

- Code outside `pkg/providers` and `cmd` never imports a provider or a cloud SDK.
  A test enforces this.
- A provider does not import another provider.
- Nodes carry their cloud in `Provider`. A node's ID is the provider's globally unique
  name for the resource: an ARN on AWS.
- Node and edge kinds describe what something does, not what one cloud calls it.
  A `bucket` is any object store, and a `role` any identity that can be taken on.
- Provider-specific detail goes in `Props`.
- Every provider is read-only.

## Adding a provider

Implement `provider.Provider` in `pkg/providers/<name>/`: `Cloud` names the
cloud, and `Collect` reads one account and returns its graph and whatever could
not be read. Add the name to `pkg/cloud`.

Inside the provider, keep its own inventory, collector and access evaluation.
Don't reuse the AWS types: Azure role assignments and GCP IAM bindings work
differently from AWS policies. What the providers have in common is the graph
they produce.
