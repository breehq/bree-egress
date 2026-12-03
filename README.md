# bree-egress

How Bree's agents use credentials without ever holding one. This repo builds
two services from one image:

- **`bree-egress`**, the credential provider for Agent Substrate's egress
  gateway: it adds credentials to a sandbox's outbound requests.
- **`bree-gitgw`**, Bree's git gateway: a sandbox's `origin`, which pushes and
  fetches as the person the agent works for.

It's part of [Bree](https://github.com/breehq/bree). The vision, architecture
and decisions live in the home repo, and this repo is cloned into it as
`egress/` by `bin/bootstrap`.

## Why

Agents run with a shell, and anything a shell can read, a model can leak.
So Bree's rule is that no token, key or secret ever enters a sandbox
([ADR 0003](https://github.com/breehq/bree/blob/main/docs/decisions/0003-credentials-never-in-sandbox.md)),
not even git's. Credentials are added on the way out, at a boundary the agent
can't reach, and chosen per request for the person the work is for. A
compromised sandbox has nothing to steal, and revoking a credential works at
once.

Neither service decides anything itself.
[`bree-core`](https://github.com/breehq/bree-core) holds every credential and
makes every decision; these services ask it, per request, and hold and cache
nothing.

## bree-egress

Every connection a sandbox makes leaves through
[Agent Substrate](https://github.com/agent-substrate/substrate)'s egress
gateway, which denies by default. For hosts that need a credential, the
gateway intercepts TLS and replaces a placeholder header with the real value,
which it asks a credential provider for ([ADR 0006](https://github.com/breehq/bree/blob/main/docs/decisions/0006-substrate-router-and-egress.md)).
bree-egress is that provider.

1. The gateway calls `FetchSecret` with an `ate-secret://bree.bot/<org>/<name>`
   URI and the identity of the actor it verified. bree-egress accepts only
   the gateway's mTLS identity.
2. bree-egress asks the core's `/internal/v0/credentials`, proving who it is
   with a projected service-account token. The core maps the actor to its
   session and to the principal the work is for, checks the secret's grant,
   audits the release, and answers with the credential or a refusal.
3. A refusal becomes a 403 at the gateway. If the core can't be reached, the
   gateway answers 503 and the agent can retry. Nothing unknown is let
   through.

A credential URI names a role, such as the acting person's GitHub token, not
a stored value, so the identity in use follows the work without the policy
changing ([ADR 0012](https://github.com/breehq/bree/blob/main/docs/decisions/0012-org-runtime-and-secrets.md)).

## bree-gitgw

A workspace's `origin` is the git gateway, not the provider
([ADR 0017](https://github.com/breehq/bree/blob/main/docs/decisions/0017-git-providers.md)).
It serves git's smart HTTP protocol at
`/<host>/<owner>/<name>.git/{info/refs,git-upload-pack,git-receive-pack}`,
and nothing else.

- Substrate's egress gateway adds the actor's token to each request, so git in
  the sandbox holds only a placeholder.
- For every request, the gateway asks the core's `/internal/v0/git/authorize`,
  with a push's ref updates read from the start of its body. The core checks
  that the actor is a task agent working in that repository, and that a push
  only updates branches the repository's rules allow, then answers with a
  token for the person the agent acts for (or Bree's own app, for its own
  work), limited to that repository.
- The gateway forwards to the provider with that token and never forwards the
  actor's. A refusal is answered in git's terms, as a rejected ref or an `ERR`
  line, so the agent sees why.
- Each push's outcome goes back to the core (`/internal/v0/git/report`), which
  is how a task learns its branch.

## Development

Go, the standard library plus gRPC.

```bash
go test ./...
CGO_ENABLED=1 go test -race ./...
docker build -t bree-egress .
```

`proto/` is Substrate's `credprovider.proto`, vendored from the release the
home repo pins, and `bin/gen-proto` regenerates the Go code. The deployments
are `deploy/bree-egress.yaml` and `deploy/bree-gitgw.yaml`; the home repo's
`bin/dev` builds and deploys both to the local cluster. Logs never contain a
credential or a request's headers. Read [AGENTS.md](AGENTS.md) before changing
anything.

## License

[PolyForm Shield 1.0.0](LICENSE.md): you may use, change and run Bree for
any purpose except providing a product that competes with it.

`proto/` and the code generated from it (`internal/credprovider/`) are Agent
Substrate's, under the Apache License 2.0, as their headers say.
