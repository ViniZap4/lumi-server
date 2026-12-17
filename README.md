# lumi-server

Backend for **lumi v2**: a multi-tenant collaborative note-taking server.

See [SPEC.md](https://github.com/ViniZap4/lumi/blob/main/SPEC.md) in the lumi
monorepo for the full architecture, data model, API surface, and rollout plan.

## Status

- `main` is the v2 server (multi-tenant, Yjs CRDT sync, federation, optional enterprise layer). The v1 single-password hub is gone.
- Go 1.26 (`toolchain go1.26.12`), Postgres 16, yrs via cgo (`make libyrs`).

## Quick start (dev)

```sh
cp .env.example .env
docker compose up -d postgres
make dev
```

Tests: `GOTOOLCHAIN=go1.26.12 go test ./...` (needs `make libyrs` first; DB tests read `LUMI_TEST_DATABASE_URL`). Docs: `docs/` (ADMIN, AI, FILES, IMPORT, OPS).

## Layout

```
cmd/lumi-server/           binary entrypoint
internal/
  api/                     Fiber routes + middleware
  auth/                    sessions, login, password hashing, middleware
  config/                  env parsing
  domain/                  canonical types, errors, capability vocabulary
  invites/                 invite generation + accept flow
  members/                 vault membership
  notes/                   note metadata + CRDT bridge; ops executor (docs/OPS.md)
  agent/                   lpk_ agent tokens, ai_policy, consents, confirmations (docs/AI.md)
  roles/                   custom per-vault roles
  specops/                 vendored lumi-spec registry, planners, vectors (scripts/sync-spec.sh)
  storage/
    fs/                    SafeJoin, atomic write, vault.yaml
    pg/                    sqlc-generated queries
  users/                   user CRUD
  vaults/                  vault CRUD
  access/ orgs/ groups/ folders/   enterprise layer: org, groups, grants, restricted folders
  sso/ mfa/ deviceflow/ secretbox/ retention/   SSO, MFA, TUI device flow, secret keyring, audit prune
  wsync/ crdt/ federation/ feed/   live sync, yrs wrapper, server-to-server relay, SSE feed
  admin/ publish/ calendar/        admin API, publish mirrors, ICS feeds
migrations/                SQL migrations (numbered by merge order, see scripts/check-migrations.sh)
```

## Pillars

1. Security first / LGPD compliance
2. Performance
3. DX
4. Scale
5. UX
6. UI
7. QA

See SPEC.md.

## Part of lumi

Component of the [lumi monorepo](https://github.com/ViniZap4/lumi).
