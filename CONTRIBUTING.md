# Contributing

## Build and test locally

Install Git, curl, and Go. [`go.mod`](go.mod) requires Go 1.27.0 or newer. The [Go and PostgreSQL workflow](.github/workflows/go.yml) pins Go 1.27.5 and sets `GOTOOLCHAIN=local`. The root [Makefile](Makefile) also sets `GOTOOLCHAIN=local` and uses only the toolchain already on `PATH`. It does not download a toolchain. If `go` is missing, or older than the version in `go.mod`, the target stops with an error.

```sh
make help
make lint
make test
make build
```

`make help` lists the targets. `make lint` requires `gofmt -l .` to be empty, then runs `go vet ./...` and `go mod verify`. `make test` runs `go test -race -count=1 ./...`. PostgreSQL tests skip when `PGTEST_DSN` is unset, so a passing `make test` is not the full [Go and PostgreSQL workflow](.github/workflows/go.yml). `make build` compiles each main package under `./cmd` into `bin/`. `make run` builds and runs only `bin/agent-control-panel`. `make clean` deletes `bin/` only and does not clear the Go build cache.

`make lint`, `make test`, `make build`, and `make run` do not start PostgreSQL or JetStream. They are helpers for a local checkout. They are not a production deployment, and they do not show database connectivity or end-to-end execution readiness.

## Local Compose quickstart

On Linux, install Docker Engine with Compose v2, OpenSSL, and curl. The steps and limits are in the [local Compose guide](deploy/dev/README.md). From this checkout:

```sh
make dev-up
make dev-status
make dev-down
```

`make dev-up` runs `./deploy/dev/verify.sh`. The stack starts read-only Operations and private PostgreSQL. It is not an Agent task execution installation.

## Pull requests

Use the checklist in [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md). Describe the behavior change. For a pull request that is ready to merge into `main`, record the target branch and the exact base and head commit SHAs, the change class, the affected authority, which governance gates apply (or why none do), evidence for the tested commit, side-effect safety, and how to roll the change back. Draft pull requests can leave those fields incomplete until they are marked ready. CI evidence applies only to the tested commit, environment, and assertions. Do not describe the change as production-ready, as authorization for Runtime dispatch or protected effects, or as a signed release.

## Issue references

In a pull request title, pull request body, or commit message, refer to an issue only as `Refs #N`. Do not place close, closes, fix, fixes, resolve, or resolves next to an issue number, including in a negated sentence.

Install and run problems use [.github/ISSUE_TEMPLATE/bug_report.yml](.github/ISSUE_TEMPLATE/bug_report.yml). Documentation gaps use [.github/ISSUE_TEMPLATE/docs_gap.yml](.github/ISSUE_TEMPLATE/docs_gap.yml). A suspected vulnerability is not a public issue. Follow [SECURITY.md](SECURITY.md).

## Agent contributors

Read [AGENTS.md](AGENTS.md) before editing. ACP owns Tenant/Project, Agent/Release, SessionIdentity, and RunIntent authority only. Runtime execution, EngageGuard approvals and protected effects, and external query execution retain separate authority.

## License

This repository has no `LICENSE` file. This document does not state or grant a license.
