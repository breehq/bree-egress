# AGENTS.md: bree-egress

Bree's credential provider for Agent Substrate's egress gateway. Credentials are injected into a sandbox's outbound requests and never enter the sandbox.

## Read first

This repo is one project of Bree. The rules that apply to every Bree repo are in the home repo:

- `../AGENTS.md` when this repo is checked out inside the home repo, or [breehq/bree/AGENTS.md](https://github.com/breehq/bree/blob/main/AGENTS.md)
- [docs/architecture.md](https://github.com/breehq/bree/blob/main/docs/architecture.md) and [docs/decisions/](https://github.com/breehq/bree/tree/main/docs/decisions)

## Scope

Implements Substrate's `CredentialProvider.FetchSecret` gRPC plugin API for `ate-secret://bree.bot/...` URIs. Substrate's egress gateway does the enforcement: default deny, TLS interception and header replacement. Per request, this service gets the identity of the actor the gateway verified. It resolves actor → session → current turn principal → credential by asking bree-core, and returns the credential to be injected. It accepts only the gateway's mTLS identity. Every resolution is audited. See ADR 0006 in the home repo.

Fail closed: if the core can't be reached or the answer is unknown, return an error so the gateway denies the request.

It also builds `bree-router-bridge`, which runs beside the core in its pod: plain HTTP on loopback, forwarded to Substrate's router over mTLS with the pod's identity, because Erlang/OTP won't present the router's Ed25519-signed client certificates.

It also builds `bree-gitgw`, Bree's git gateway (ADR 0017): git's smart HTTP protocol for sandboxes, at `/<host>/<owner>/<name>.git/{info/refs,git-upload-pack,git-receive-pack}` and nothing else. Substrate's egress gateway injects the actor's JWT; for every request bree-gitgw asks the core's `/internal/v0/git/authorize` (with a push's ref updates, read from the start of its body), forwards to the provider with the credential the core returns, and reports each push's outcome to `/internal/v0/git/report`. It never forwards the actor's JWT, and answers a refusal in git's terms (a rejected ref, an `ERR` line) so the agent sees why.

## Working here

- Go, standard library plus gRPC. `go test ./...`; before committing, `CGO_ENABLED=1 go test -race ./...`.
- `proto/` is Substrate's `credprovider.proto`, vendored from the release the home repo pins. `bin/gen-proto` regenerates `internal/credprovider/`.
- It holds no secrets and caches none: each request is the core's decision, so a revoked credential stops working at once.
- `deploy/bree-egress.yaml` and `deploy/bree-gitgw.yaml` are the Kubernetes deployments, from one image (`/bree-egress` is its entrypoint, `/bree-gitgw` the gateway's command); the home repo's `bin/dev` builds and deploys them to the dev cluster.
- Deploys never interrupt work: each service runs two replicas spread across nodes, with a disruption budget and a rolling update that adds before it removes. On SIGTERM, `internal/shutdown` fails readiness, keeps the listener open while endpoints are removed, then drains in-flight work (`--shutdown-delay`, `--drain-timeout`; the grace period covers both). `internal/corecall` retries a call to the core once on a refused connection, or a reset one for calls safe to repeat, and never retries a reply.
- Never log a secret's value or a request's headers. Log the URI or repository, the actor or decision, and the outcome.

## Status

Serves `FetchSecret` over mTLS (servicedns pod certificate; only the gateway's podidentity certificate accepted) and asks the core's `/internal/v0/credentials` with its projected service-account token (ADR 0012).
