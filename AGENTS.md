# AGENTS.md: bree-egress

The egress gateway: the only way out of an agent sandbox apart from the MCP tool gateway.

## Read first

This repo is one project of Bree. The rules that apply to every Bree repo are in the home repo:

- `../AGENTS.md` when this repo is checked out inside the home repo, or [benjaminwood/bree/AGENTS.md](https://github.com/benjaminwood/bree/blob/main/AGENTS.md)
- [docs/architecture.md](https://github.com/benjaminwood/bree/blob/main/docs/architecture.md) and [docs/decisions/](https://github.com/benjaminwood/bree/tree/main/docs/decisions)

## Scope

Denies everything by default, applies per-host allowlists from policy, and injects the turn principal's credentials into requests to allowed hosts (including model APIs), so the sandbox never sees a token. Policy and credential decisions come from bree-core. Every decision is audited. Prefer an existing proxy plus a small decision service over building a proxy.

Fail closed: if the core can't be reached or the decision is unknown, the request is denied.

## Status

No code yet.
