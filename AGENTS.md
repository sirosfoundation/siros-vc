# Working on siros-vc

Module: `github.com/sirosfoundation/siros-vc`. This repository is the SIROS line, split from
[SUNET/vc](https://github.com/SUNET/vc). The module path was renamed from `github.com/SUNET/vc` when
the v1.0.0 line was cut.

That means a port from upstream now **conflicts on every import path**. Rewrite
`github.com/SUNET/vc/...` to `github.com/sirosfoundation/siros-vc/...` when porting; the conflict is
mechanical, and resolving it in favour of either side wholesale is wrong.

Use gopls (MCP) for definitions, references and callers instead of reading whole files.

## Keeping parity with SUNET/vc

Three repositories are in play, and putting a change in the wrong one is the main way the two lines
drift apart:

- **`SUNET/vc`** — upstream. Bug fixes and security fixes go here **first**, so every deployer of the
  upstream line gets them. We have pull access only: we cannot merge, resolve review threads, request a
  Copilot re-review, or rerun CI there.
- **`sirosfoundation/vc`** — a real fork of upstream, kept as the two-way staging area. Branches
  destined for an upstream pull request live here, and upstream commits can be test-built here under
  upstream's own import paths before being ported.
- **`sirosfoundation/siros-vc`** — this repository, the SIROS line. Features land here directly.

### Deciding where a change belongs

Ask what the change is, not where you happen to be working:

- Fixes a defect both lines have → upstream first, then it reaches this line through the merge.
- Builds on something only this line has → here.
- Touches a file this line has rewritten → here, and say so on the upstream issue if one exists.

A fix that lands on only one line is the failure this process exists to prevent. If you fix something
here that upstream also has, open the matching pull request upstream in the same session, or say
plainly in your report that you did not.

### Porting a change from upstream

**Judge divergence, not titles.** Keep `SUNET/vc` as a second remote and compare paths:

```bash
git remote add upstream git@github.com:SUNET/vc.git   # SSH, never HTTPS
git fetch upstream
git diff --name-only $(git merge-base HEAD upstream/main)..HEAD -- . ':!vendor'
```

An upstream commit that touches none of those paths cherry-picks cleanly and should land as a pull
request. One that touches a diverged path needs a human decision; file it as an issue naming the
conflicting paths rather than forcing the pick.

Give every ported item a dedup key in its body so a later pass does not file it twice:

```
upstream: SUNET/vc#1234 @ <merge-sha>
```

### Merging upstream in

**Merge, never rebase.** This line is published and rewriting it breaks every pin downstream. Merge
`upstream/main` in weekly and before every release.

Do not cherry-pick ahead of the merge. If something is urgent enough to pick early, use
`git cherry-pick -x` so the later merge can see it.

### The trap to know about

Upstream does not merge our pull requests directly. The maintainer cuts a `<branch>-merge` branch,
often squashed or adapted, and merges that; our original pull request stays open and looks unmerged.
So **by-hash ancestry lies**. In one November sweep, ancestry said "not merged" while 285 of 330 files
were byte-identical on upstream's main.

Before rebasing or re-porting anything, check the content:

```bash
git diff upstream/main...HEAD --stat     # what the branch still proposes
git diff upstream/main HEAD -- <file>    # empty => that file already landed
```

An empty two-dot diff on the central file means the work is already upstream. Do not rebase it — that
manufactures `add/add` conflicts on identical files. Report it instead; closing a pull request is the
maintainer's call.

## Repo map

## Services

Each service has an entrypoint in `cmd/<svc>/main.go` and logic in `internal/<svc>/`. Typical layout: `apiv1` (business logic, `Client`), `httpserver`, `grpcserver`, `db`, `cache`.

- `apigw`: gateway, auth providers, data sources, importer, inbound and outbound integrations. Calls the other services over gRPC.
- `issuer`: credential issuance, audit log.
- `registry`: token status list issuer and storage.
- `verifier`: presentation verification, notifications, middleware.
- `wallet`: wallet client logic (`cmd/wallet`).

Other entrypoints: `cmd/vc20-test-server`, `cmd/zkvegaverifyworker`.

## Shared packages (`pkg/`)

- Protocols: `openid4vci`, `openid4vp`, `oauth2`, `oauth2client`, `openidfederation`, `didcomm`, `eduapi`, `oeapi`.
- Credential formats: `sdjwtvc`, `mdoc`, `vc20`, `bbs`, `credential`.
- Crypto and trust: `crypto`, `jose`, `pki`, `trust`, `keyresolver`, `revocation`, `tokenstatuslist`.
- Infrastructure: `configuration`, `dbservice`, `sqlstore`, `cache`, `messagebroker`, `pubsub`, `grpchelpers`, `httphelpers`, `logger`, `metric`, `trace`.
- Health: `status` (aggregator and build-time variables).

## Generated and external code

- `internal/gen/`: generated from `proto/` with `make proto`. Do not edit.
- `vendor/`, `third_party/`: not project code.
