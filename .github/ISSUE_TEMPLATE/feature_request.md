---
name: Feature request
about: Propose a new capability, policy control, or ergonomic improvement
title: "[feat]: "
labels: ["enhancement"]
assignees: []
---

## Problem / Use Case

Describe the problem you are trying to solve or the workflow that is currently difficult or unsupported.

## Proposed Solution

Describe the behavior, CLI interface, policy schema, or endpoint design you have in mind.

## Security & Determinism Considerations

`lease-proxy` is a deterministic, fail-closed capability attenuation boundary:

- How should this feature behave **by default** (fail-closed)?
- Does it interact with monotonic lease narrowing across **Data**, **Tool**, **Scope**, or **Time**?
- Does it affect offline Layer 0 / Layer 1 / Layer 2 compliance receipt verification?

## Alternatives Considered

Any workarounds or alternative designs you considered.
