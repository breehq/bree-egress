# AGENTS.md: bree-egress

Bree's credential provider for Agent Substrate's egress gateway. Credentials are injected into a sandbox's outbound requests and never enter the sandbox.

## Read first

This repo is one project of Bree. The rules that apply to every Bree repo are in the home repo:

- `../AGENTS.md` when this repo is checked out inside the home repo, or [benjaminwood/bree/AGENTS.md](https://github.com/benjaminwood/bree/blob/main/AGENTS.md)
- [docs/architecture.md](https://github.com/benjaminwood/bree/blob/main/docs/architecture.md) and [docs/decisions/](https://github.com/benjaminwood/bree/tree/main/docs/decisions)

## Scope

Implements Substrate's `CredentialProvider.FetchSecret` gRPC plugin API for `ate-secret://bree.bot/...` URIs. Substrate's egress gateway does the enforcement: default deny, TLS interception and header replacement. Per request, this service gets the identity of the actor the gateway verified. It resolves actor → session → current turn principal → credential by asking bree-core, and returns the credential to be injected. It accepts only the gateway's mTLS identity. Every resolution is audited. See ADR 0006 in the home repo.

Fail closed: if the core can't be reached or the answer is unknown, return an error so the gateway denies the request.

## Working here

- Go, standard library plus gRPC. `go test ./...`; before committing, `CGO_ENABLED=1 go test -race ./...`.
- `proto/` is Substrate's `credprovider.proto`, vendored from the release the home repo pins. `bin/gen-proto` regenerates `internal/credprovider/`.
- It holds no secrets and caches none: each request is the core's decision, so a revoked credential stops working at once.
- `deploy/bree-egress.yaml` is the Kubernetes deployment; the home repo's `bin/dev egress` builds and deploys it to the dev cluster.
- Never log a secret's value. Log the URI, the actor and the outcome.

## Status

Serves `FetchSecret` over mTLS (servicedns pod certificate; only the gateway's podidentity certificate accepted) and asks the core's `/internal/v0/credentials` with its projected service-account token (ADR 0012).
