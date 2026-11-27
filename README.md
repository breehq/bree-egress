# bree-egress

Bree's credential provider for Agent Substrate's egress gateway. Credentials are injected into a sandbox's outbound requests and never enter the sandbox.

Part of [Bree](https://github.com/benjaminwood/bree). The vision, architecture and decisions live in the home repo, and this repo is cloned into it as `egress/` by `bin/bootstrap`.

## How it works

The egress gateway calls `FetchSecret` with an `ate-secret://bree.bot/<org>/<name>`
URI and the SPIFFE ID of the actor making the request. bree-egress passes both to
bree-core, proving who it is with a projected service-account token, and returns
what the core decides: the credential, or a refusal the gateway turns into a 403.
If the core can't be reached, the gateway answers 503 and the actor can retry.

## The git gateway

`bree-gitgw` serves git's smart HTTP protocol to sandboxes. Each request is
authorized by bree-core, which chooses the credential for the person the agent acts for
and the repository; the gateway forwards to the provider with it and holds
none of its own (ADR 0017).

```bash
go test ./...
docker build -t bree-egress .
```
