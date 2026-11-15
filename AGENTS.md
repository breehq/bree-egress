# AGENTS.md: bree-egress

Bree's credential provider for Agent Substrate's egress gateway. Credentials are injected into a sandbox's outbound requests and never enter the sandbox.

## Read first

This repo is one project of Bree. The rules that apply to every Bree repo are in the home repo:

- `../AGENTS.md` when this repo is checked out inside the home repo, or [benjaminwood/bree/AGENTS.md](https://github.com/benjaminwood/bree/blob/main/AGENTS.md)
- [docs/architecture.md](https://github.com/benjaminwood/bree/blob/main/docs/architecture.md) and [docs/decisions/](https://github.com/benjaminwood/bree/tree/main/docs/decisions)

## Scope

Implements Substrate's `CredentialProvider.FetchSecret` gRPC plugin API for `ate-secret://bree.bot/...` URIs. Substrate's egress gateway does the enforcement: default deny, TLS interception and header replacement. Per request, this service gets the identity of the actor the gateway verified. It resolves actor → session → current turn principal → credential by asking bree-core, and returns the credential to be injected. It accepts only the gateway's mTLS identity. Every resolution is audited. See ADR 0006 in the home repo.

Fail closed: if the core can't be reached or the answer is unknown, return an error so the gateway denies the request.

## Status

No code yet.
