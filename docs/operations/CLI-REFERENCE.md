# Command-line reference

This page is the command reference for the seven main packages under `cmd/`
on the current source tree. It records the purpose stated in the program
comment or the repository README, how to build and run each one, the help
text the program prints, and the environment variables its code reads.
Nothing here establishes production deployment, Runtime dispatch, or
protected effects.

Build from the repository root with the Go version in `go.mod`. The first
build may need network access to download modules. `make build` compiles
every program below into `bin/<name>`. There is no separate Makefile target
per program, except `make build-operations` and `make run` for
`agent-control-panel` only. `make run` honors `LISTEN_ADDR` the same way as
that binary.

Programs that call `pgxpool.ParseConfig` also read the PostgreSQL driver
variables in [PostgreSQL driver environment](#postgresql-driver-environment).
Connection-string keys override those variables.

The Go flag package prints a bool flag without a type, and it omits the
parenthetical default when the default is the zero value. String flags below
are `flags.String` with default `""`. Bool flags are `flags.Bool` with
default `false`. A leading single dash is the form `PrintDefaults` uses. The
same package accepts a second dash on those names.

## acp-authority-api

Serves the bounded internal execution authority. The migration job owns DDL;
this executable must use a dedicated read-only data-access role and never
receives OAuth access tokens or agent credentials. The repository README also
describes it as serving tenant-scoped RunIntent lookups over mTLS, and signed
Decision publication records when release artifacts and a signing key are
configured.

```sh
go run ./cmd/acp-authority-api
make build
./bin/acp-authority-api
```

This binary defines no flags and has no help path. `main` always calls
`readConfig(os.Getenv)`. When that configuration is complete, `serve` opens
PostgreSQL and at least one TLS listener. `-h` is not parsed. Do not start
the process to discover usage when those variables are set.

`readConfig` uses `os.Getenv`. Unset and empty are both empty strings.

| Variable | Default | Required |
| --- | --- | --- |
| `ACP_AUTHORITY_DATABASE_URL` | none | yes |
| `ACP_AUTHORITY_TLS_CERT` | none | yes |
| `ACP_AUTHORITY_TLS_KEY` | none | yes |
| `ACP_AUTHORITY_CLIENT_CA` | none | yes |
| `ACP_AUTHORITY_PEER_SPIFFE_ID` | none | yes |
| `ACP_AUTHORITY_TENANT` | none | yes |
| `ACP_AUTHORITY_LISTEN_ADDR` | `127.0.0.1:8444` when empty | no |
| `ACP_AUTHORITY_RELEASE_DIRECTORY` | empty | only together with `ACP_AUTHORITY_PUBLICATION_KEY` |
| `ACP_AUTHORITY_PUBLICATION_KEY` | empty | only together with `ACP_AUTHORITY_RELEASE_DIRECTORY` |
| `ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID` | empty | only together with `ACP_AUTHORITY_GUARD_LISTEN_ADDR` |
| `ACP_AUTHORITY_GUARD_LISTEN_ADDR` | empty | only together with `ACP_AUTHORITY_GUARD_PEER_SPIFFE_ID` |
| `ACP_AUTHORITY_LOCAL_BOUND_REVIEW_CANDIDATE` | empty (disabled) | optional; `1` only for the isolated Golden Path |

If any of the six required values is empty, startup returns `database, mTLS
trust and tenant configuration required`. Exactly one of the release directory
and publication key returns `publication requires both release artifacts and
signing key`. Both empty leaves publication disabled. Both set is the
publication configuration described in the golden-path note linked below.

The guard peer and guard address must both be empty or both be set. Both
empty leaves the guard listener disabled. Both set also requires the
publication key, a guard address different from `ACP_AUTHORITY_LISTEN_ADDR`
(after the default above), and a guard peer different from
`ACP_AUTHORITY_PEER_SPIFFE_ID`. Otherwise startup returns `Guard requires a
distinct mTLS workload listener and current release publication`.

The optional local bound-review candidate enables the existing v2 original
admission-subject and v3 complete tool-binding observation endpoints on the
same dedicated Guard mTLS listener. The default remains disabled; setting
`1` requires distinct numeric `127.0.0.1` listeners, an explicitly
provisioned `acp_authority_*` read-only LOGIN in a disposable
`acp_golden_bound*` loopback PostgreSQL database, and the current immutable
release publication. The existing fresh read-role gate applies to both
routes. A v2 release must bind its exact read-only capabilities and tool tuples.
These are read-only candidate observations: they neither evaluate reviewer
approval or risk nor authorize execution, issue a Permit, or register the
Guard candidate migration. Do not configure this mode in a shared or
production deployment.

`serve` passes `ACP_AUTHORITY_DATABASE_URL` to `pgxpool.ParseConfig`. That
call reads every variable in [PostgreSQL driver
environment](#postgresql-driver-environment): `PGHOST`, `PGPORT`,
`PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`, `PGAPPNAME`,
`PGCONNECT_TIMEOUT`, `PGSSLMODE`, `PGSSLKEY`, `PGSSLCERT`, `PGSSLCERTMODE`,
`PGSSLSNI`, `PGSSLROOTCERT`, `PGSSLPASSWORD`, `PGSSLNEGOTIATION`,
`PGTARGETSESSIONATTRS`, `PGSERVICE`, `PGSERVICEFILE`, `PGTZ`, `PGOPTIONS`,
`PGMINPROTOCOLVERSION`, `PGMAXPROTOCOLVERSION`, `PGCHANNELBINDING`,
`PGREQUIREAUTH`, and `HOME`. Keys already present in the database URL win.

Related: [RunIntent admission](../implementation/RUNINTENT-ADMISSION.md)
(listen default and the six required variables), [P0 golden
path](../roadmap/P0-GOLDEN-PATH.md) (release directory and publication key).

## acp-devctl

Initializes and probes the isolated Compose development stack; optionally accepts or reconciles one existing catalog-bound Goal in a separately configured local Runtime.

```sh
go run ./cmd/acp-devctl migrate
go run ./cmd/acp-devctl probe
make build
./bin/acp-devctl migrate
./bin/acp-devctl probe
```

`-h`, `--help`, `-help`, and `help` as the sole argument print help to
stdout and exit 0 without opening databases, credentials or HTTP connections.
`version` (or `-version`/`--version`) prints the build version, VCS revision,
modified state and Go version. `version --json` returns a structured report
(`schema_version=1.0`, `project=acp`, `command=acp-devctl`, `version`,
`source_sha`, `modified`, `go_version`). Unstamped source identity is
`unknown` and unknown modification state is JSON null, never a release claim.
Invalid arguments still exit 1, including command-specific `migrate -h`.
The acceptance commands require exactly two private file arguments.

Operational subcommands:

| Subcommand | What the code does |
| --- | --- |
| `migrate` | Reads `ACP_DEV_PG_ADDRESS` and `ACP_DEV_PG_PASSWORD_FILE`, then applies the existing RunIntent migrations. The password file must be a single 64-character lowercase hex string, optionally followed by one newline. |
| `probe` | `GET http://127.0.0.1:8080/readyz` with a 2 second timeout. It does not read those two variables. The address is the literal in `probe`, not `LISTEN_ADDR`. |
| `accept PREPARED_GOAL BEARER_FILE` | Explicitly accept one existing PENDING Goal into a trusted local Runtime, or return its existing ACCEPTED identity. Requires the original current OAuth/catalog authority, both create and dispatch scopes, and operator-provisioned mTLS. |
| `reconcile PREPARED_GOAL BEARER_FILE` | Explicitly recover an UNKNOWN or expired claim via the bound Runtime inspection protocol, not a second accept request. |
| `admit-sre`, `accept-sre`, `reconcile-sre`, `start-sre`, `status-sre` (each with `SRE_MANIFEST BEARER_FILE`) | Explicit local typed SRE reference workflow; start requires a separate start scope. No model/tool execution. |

`migrate` builds a URL with user `acp_dev`, database `acp_dev`, host from
`ACP_DEV_PG_ADDRESS`, the password from the file, and `sslmode=disable`, then
calls `pgxpool.ParseConfig`. That call reads `PGHOST`, `PGPORT`, `PGDATABASE`,
`PGUSER`, `PGPASSWORD`, `PGPASSFILE`, `PGAPPNAME`, `PGCONNECT_TIMEOUT`,
`PGSSLMODE`, `PGSSLKEY`, `PGSSLCERT`, `PGSSLCERTMODE`, `PGSSLSNI`,
`PGSSLROOTCERT`, `PGSSLPASSWORD`, `PGSSLNEGOTIATION`, `PGTARGETSESSIONATTRS`,
`PGSERVICE`, `PGSERVICEFILE`, `PGTZ`, `PGOPTIONS`, `PGMINPROTOCOLVERSION`,
`PGMAXPROTOCOLVERSION`, `PGCHANNELBINDING`, `PGREQUIREAUTH`, and `HOME`.
The URL's user, password, host, database, and `sslmode` override the matching
driver variables. `probe` does not call `ParseConfig`. Its `http.Transport`
leaves `Proxy` nil, so it does not read proxy variables.

| Variable | Default | Read by |
| --- | --- | --- |
| `ACP_DEV_PG_ADDRESS` | none; empty fails before connecting | `migrate` |
| `ACP_DEV_PG_PASSWORD_FILE` | none; empty fails before connecting | `migrate` |

Related: [Compose development stack](../../deploy/dev/README.md).
`deploy/dev/compose.yaml` sets the two variables on the migrate service and
uses `acp-devctl probe` as the operations healthcheck.
`deploy/dev/execution-preview.py` runs `acp-devctl migrate` with the same
variables.

For the operator-only local acceptance commands see
[Native install preview: explicit local acceptance](../../deploy/dev/EXECUTION-INSTALL.md#explicit-local-acceptance).
They additionally read the following required settings, with no defaults:

| Setting | Meaning |
| --- | --- |
| `ACP_DEV_ACCEPT_ENABLE` | Must be exactly `true`; omitted by default. |
| `ACP_DEV_PG_ADDRESS`, `ACP_DEV_PG_PASSWORD_FILE` | Numeric 127.0.0.1 TCP, explicit port; private acp_dev development owner credential. |
| `ACP_DEV_OAUTH_ISSUER`, `ACP_DEV_OAUTH_ENDPOINT` | Numeric loopback HTTPS issuer and same-origin introspection endpoint. |
| `ACP_DEV_OAUTH_AUDIENCE`, `ACP_DEV_OAUTH_CLIENT_ID`, `ACP_DEV_OAUTH_CLIENT_SECRET_FILE`, `ACP_DEV_OAUTH_CA_FILE` | Trusted local resource-server identity, private secret and trusted CA. |
| `ACP_DEV_RUNTIME_ORIGIN`, `ACP_DEV_RUNTIME_SPIFFE_ID`, `ACP_DEV_RUNTIME_CA_FILE`, `ACP_DEV_RUNTIME_CLIENT_CERT_FILE`, `ACP_DEV_RUNTIME_CLIENT_KEY_FILE` | Numeric loopback HTTPS Runtime origin, exact server URI identity, trust roots and independently provisioned client certificate/private key. |

No token or credential is accepted on the command line; only private file
paths. No default Runtime connection or production execution is enabled.


## acp-evidence-verify

Verifies source-signed, same-Run lifecycle receipt consistency. It does not
grant permissions or release resources.

```sh
go run ./cmd/acp-evidence-verify -h
make build
./bin/acp-evidence-verify -h
```

Help is not a successful verification. For a single argument `-h` or
`--help`, the process prints usage to stderr, prefixed with `EVIDENCE
PACKAGE BLOCKED:`, and exits 1. It does not read the evidence files. The
argument `help` or `-help` does not take that path. It exits 1 with the
mandatory-argument error and does not print the flag list.

`-h` and `--help` print:

```text
EVIDENCE PACKAGE BLOCKED: Usage of acp-evidence-verify:
  -archive-pub string
    	optional independently trusted archival issuer public key
  -archive-seal string
    	optional independently signed historical capture-time assertion
  -expected string
    	independently sourced exact Run/fault/provider binding
  -package string
    	bounded signed evidence package
  -require-linked
    	opt in to complete source-signed upstream receipt digest graph (live only)
  -trust-dir string
    	out-of-band service public keys
```

The `help` argument prints:

```text
EVIDENCE PACKAGE BLOCKED: --package, --expected and --trust-dir are mandatory
```

| Name as printed | Printed type | Printed default | Description as printed |
| --- | --- | --- | --- |
| `-package` | `string` | omitted (zero value `""`) | bounded signed evidence package |
| `-expected` | `string` | omitted (zero value `""`) | independently sourced exact Run/fault/provider binding |
| `-trust-dir` | `string` | omitted (zero value `""`) | out-of-band service public keys |
| `-archive-seal` | `string` | omitted (zero value `""`) | optional independently signed historical capture-time assertion |
| `-archive-pub` | `string` | omitted (zero value `""`) | optional independently trusted archival issuer public key |
| `-require-linked` | omitted (`bool`) | omitted (zero value `false`) | opt in to complete source-signed upstream receipt digest graph (live only) |

`--package`, `--expected`, and `--trust-dir` appear in the mandatory-argument
error. The flag package accepts the same double-dash form for the other
names. Empty `-package`, `-expected`, or `-trust-dir` fails with that error.
`-archive-seal` and `-archive-pub` must both be set or both be empty.
`-require-linked` cannot be combined with `-archive-seal`.

The command does not call `os.Getenv` or `os.LookupEnv`. The packages on its
verification path do not either. `-trust-dir` is a directory of hex-encoded
public keys named `acp.pub`, `decision.pub`, `guard.pub`, `runtime.pub`,
`sandbox.pub`, `agentd.pub`, and `compute.pub`.

### Safety-report subcommand

`acp-evidence-verify safety-report --trust TRUST.json --submission SUBMISSION.json`
evaluates submitted signed reports against independently obtained policy and
verifier trust configuration. It does not authorize execution or release;
FAIL and HOLD return a nonzero exit. Use `safety-report -h` for its own flags.
The optional `--audit-summary` includes unsigned trust/submission digests
and review time alongside the safety result, not an independently signed
authorization receipt.

| Name as printed | Printed type | Description |
| --- | --- | --- |
| `-trust` | `string` | independently obtained policy and verifier trust configuration (required) |
| `-submission` | `string` | submitted signed reports and evidence (required) |
| `-audit-summary` | `bool` | include unsigned input digests and review time (default false) |

Related: [G01–G05 evidence package](../implementation/G01-G05-EVIDENCE-PACKAGE.md),
[signed evidence receipt links](../implementation/SIGNED-EVIDENCE-RECEIPT-LINKS.md).

## acp-goal

Prepares and inspects immutable Issue Goal input, then optionally submits it
for non-dispatch RunIntent admission over explicit loopback TLS. No command
dispatches Runtime work, writes GitHub, or grants tool effects. The non-production reviewer commands recover or record an explicit Guard approval decision; they do not execute the approved action.

```sh
go run ./cmd/acp-goal -h
go run ./cmd/acp-goal prepare --file docs/examples/issue-goal.example.json
make build
./bin/acp-goal prepare --file docs/examples/issue-goal.example.json
```

`-h`, `--help`, and `help`, each as the only argument, print the usage below
to stderr and exit 0. `-help` is not that switch. It is handled as an unknown
command: stderr is `acp-goal: ` plus the same usage, and the process exits 1.
None of those paths reads a manifest or opens a connection. The usage text
tells you to run `acp-goal <command> --help` for command-specific options.
`prepare -h`, `snapshot -h`, `inspect -h`, `submit -h`, and `status -h` print
the flag blocks below and exit 0 before reading input or dialing.

```text
usage: acp-goal <command> [options]

Commands:
  prepare --file PATH
  snapshot --issue-url URL
  inspect --file PATH
  submit --file PATH --url URL --token-file PATH --ca-file PATH [--hold-record PATH]
  status --file PATH --url URL --token-file PATH --ca-file PATH [--hold-record PATH]
  approval-status --operation-id ID --url URL --ca-file PATH --cert-file PATH --key-file PATH
    --reviewer-spiffe URI --server-spiffe URI (read-only; non-production)
  approval-decide --operation-id ID --approval-id ID --decision-id ID --outcome APPROVED|REJECTED
    --expected-revision N --confirm "DECIDE OUTCOME OPERATION APPROVAL" --url URL --ca-file PATH
    --cert-file PATH --key-file PATH --reviewer-spiffe URI --server-spiffe URI (non-production)

Use - as the file path to read JSON from stdin.
Run acp-goal <command> --help for command-specific options.
```

`prepare -h` and `prepare --help`:

```text
Usage of prepare:
  -file string
    	Issue Goal manifest path; - reads stdin
```

`snapshot -h` and `snapshot --help`:

```text
Usage of snapshot:
  -issue-url string
    	public GitHub Issue HTTPS URL
```

`inspect -h` and `inspect --help`:

```text
Usage of inspect:
  -file string
    	Issue Goal manifest path; - reads stdin
```

`submit -h` and `submit --help`:

```text
Usage of submit:
  -ca-file string
    	PEM trust anchor for the direct TLS Goal API
  -file string
    	prepared Issue Goal JSON path; - reads stdin
  -hold-record string
    	absolute new path in a private directory for a durable UNKNOWN/HOLD request marker
  -token-file string
    	private file containing an opaque OAuth bearer token
  -url string
    	direct https://127.0.0.1:PORT/api/v1/goals:submit endpoint
```

`status -h` and `status --help`:

```text
Usage of status:
  -ca-file string
    	explicit TLS CA trust bundle
  -file string
    	original prepared Issue Goal JSON; - reads stdin
  -hold-record string
    	optional existing private UNKNOWN/HOLD attempt file to correlate before lookup
  -token-file string
    	private OAuth bearer token file
  -url string
    	direct loopback TLS /api/v1/goals:status endpoint
```

| Command | Name as printed by that command's `-h` | Printed type | Printed default | Description as printed |
| --- | --- | --- | --- | --- |
| `prepare` | `-file` | `string` | omitted (`""`) | Issue Goal manifest path; - reads stdin |
| `snapshot` | `-issue-url` | `string` | omitted (`""`) | public GitHub Issue HTTPS URL |
| `inspect` | `-file` | `string` | omitted (`""`) | Issue Goal manifest path; - reads stdin |
| `submit` | `-file` | `string` | omitted (`""`) | prepared Issue Goal JSON path; - reads stdin |
| `submit` | `-url` | `string` | omitted (`""`) | direct https://127.0.0.1:PORT/api/v1/goals:submit endpoint |
| `submit` | `-token-file` | `string` | omitted (`""`) | private file containing an opaque OAuth bearer token |
| `submit` | `-ca-file` | `string` | omitted (`""`) | PEM trust anchor for the direct TLS Goal API |
| `submit` | `-hold-record` | `string` | omitted (`""`) | absolute new path in a private directory for a durable UNKNOWN/HOLD request marker |
| `status` | `-file` | `string` | omitted (`""`) | original prepared Issue Goal JSON; - reads stdin |
| `status` | `-url` | `string` | omitted (`""`) | direct loopback TLS /api/v1/goals:status endpoint |
| `status` | `-token-file` | `string` | omitted (`""`) | private OAuth bearer token file |
| `status` | `-ca-file` | `string` | omitted (`""`) | explicit TLS CA trust bundle |
| `status` | `-hold-record` | `string` | omitted (`""`) | optional existing private UNKNOWN/HOLD attempt file to correlate before lookup |

The non-production reviewer commands additionally accept these options;
`approval-status --help` and `approval-decide --help` print their flag blocks.

| Command | Flag | Meaning |
| --- | --- | --- |
| Both | `-operation-id` | Exact previously known operation ID |
| Both | `-url` | Direct loopback HTTPS Guard endpoint: /internal/v1/approvals:query-operation or /internal/v1/approvals:decide |
| Both | `-ca-file` | Explicit Guard TLS CA bundle |
| Both | `-cert-file` | Independently provisioned reviewer client certificate PEM |
| Both | `-key-file` | Reviewer private regular key file (0600) |
| Both | `-reviewer-spiffe` | Exact reviewer SPIFFE URI, not a workload identity |
| Both | `-server-spiffe` | Exact Guard server workload SPIFFE URI |
| `approval-decide` | `-approval-id` | Exact recovered approval identifier |
| `approval-decide` | `-decision-id` | Stable caller-generated ID; reuse unchanged after ambiguity |
| `approval-decide` | `-outcome` | APPROVED or REJECTED |
| `approval-decide` | `-expected-revision` | Exact current revision, unsigned integer, for compare-and-swap |
| `approval-decide` | `-confirm` | Exact confirmation: DECIDE OUTCOME OPERATION APPROVAL |

All reviewer strings default to empty and the expected revision to zero.
Recover status before deciding; an ambiguous response does not authorize a
different decision ID or a repeated business action.

The top-level usage prints the same names with a second dash: `--file`,
`--issue-url`, `--url`, `--token-file`, `--ca-file`, and `--hold-record`.
`--hold-record` is shown in brackets there. The command package does not call
`os.Getenv` or `os.LookupEnv`.

`prepare` does not open the network. `submit` and `status` set the HTTP
transport `Proxy` to nil and do not read proxy variables. `snapshot` and
`inspect` use `issuegoal.NewPublicIssueReader`, which clones
`http.DefaultTransport`. That transport's proxy function is
`http.ProxyFromEnvironment`. When a request is sent it reads `HTTP_PROXY`,
`http_proxy`, `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`, `no_proxy`, and
`REQUEST_METHOD`. Each defaults to empty, which means no proxy. `REQUEST_METHOD`
is the CGI check in the standard library; empty means the process is not
treated as CGI.

Related: [offline preview](OFFLINE-PREVIEW.md),
[offline prepare demo](../implementation/ISSUE-GOAL-PREPARE.md#try-the-offline-demo),
[bundled manifest](../examples/issue-goal.example.json),
[Goal TLS host](../implementation/ISSUE-GOAL-TLS-HOST.md).

## acp-goal-api

Opt-in, loopback-only, non-dispatch ACP GitHub Issue Goal admission endpoint.
It must never start a Runtime Run, execute a tool, or create a GitHub pull
request.

```sh
go run ./cmd/acp-goal-api
make build
./bin/acp-goal-api
```

This binary defines no flags and has no help path. `main` always calls
`readConfig(os.Getenv)`. When that configuration is complete, `serve` opens
PostgreSQL, OAuth introspection, a public GitHub read, and a TLS listener.
`-h` is not parsed. Do not start the process to discover usage when those
variables are set.

`readConfig` uses `os.Getenv`. Unset and empty are both empty strings. A
required value that is empty, has leading or trailing whitespace, or is longer
than 4096 bytes fails with `missing or invalid required setting <NAME>`.
Required settings have no default.

| Variable | Default |
| --- | --- |
| `ACP_GOAL_LISTEN_ADDR` | none; must be a numeric loopback IP and a port from 1 to 65535 |
| `ACP_GOAL_TLS_CERT_FILE` | none |
| `ACP_GOAL_TLS_KEY_FILE` | none |
| `ACP_GOAL_PG_DSN_FILE` | none; file contents are passed to `pgxpool.ParseConfig` |
| `ACP_GOAL_OAUTH_CA_FILE` | none |
| `ACP_GOAL_OAUTH_ENDPOINT` | none |
| `ACP_GOAL_OAUTH_ISSUER` | none |
| `ACP_GOAL_OAUTH_AUDIENCE` | none |
| `ACP_GOAL_OAUTH_CLIENT_ID` | none |
| `ACP_GOAL_OAUTH_CLIENT_SECRET_FILE` | none |
| `ACP_GOAL_TENANT_ID` | none |
| `ACP_GOAL_PROJECT_ID` | none |
| `ACP_GOAL_AGENT_ID` | none |
| `ACP_GOAL_RELEASE_ID` | none |
| `ACP_GOAL_SESSION_ID` | none |
| `ACP_GOAL_GITHUB_REPOSITORY` | none |
| `ACP_GOAL_TARGET_BRANCH` | none |
| `ACP_GOAL_RULES_DIGEST` | none |
| `ACP_GOAL_MAX_TOKENS` | none; decimal integer from 1 to 10000000 |
| `ACP_GOAL_MAX_RUNTIME_SECONDS` | none; decimal integer from 1 to 86400 |
| `ACP_GOAL_MAX_SANDBOX_SECONDS` | none; decimal integer from 1 to 86400, and not greater than `ACP_GOAL_MAX_RUNTIME_SECONDS` |
| `ACP_GOAL_ENV` | empty, which is accepted along with `production`, `development`, and `test` |
| `ACP_GOAL_GITHUB_READ_TOKEN_FILE` | empty; a non-empty path is accepted only when `ACP_GOAL_ENV=test` |
| `ACP_GOAL_ALLOW_UNPROTECTED_TEST_BRANCH` | empty, which sets branch protection required; `true` is accepted only when `ACP_GOAL_ENV` is `development` or `test` |

`serve` calls `pgxpool.ParseConfig` on the DSN file contents. That call reads
`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`,
`PGAPPNAME`, `PGCONNECT_TIMEOUT`, `PGSSLMODE`, `PGSSLKEY`, `PGSSLCERT`,
`PGSSLCERTMODE`, `PGSSLSNI`, `PGSSLROOTCERT`, `PGSSLPASSWORD`,
`PGSSLNEGOTIATION`, `PGTARGETSESSIONATTRS`, `PGSERVICE`, `PGSERVICEFILE`,
`PGTZ`, `PGOPTIONS`, `PGMINPROTOCOLVERSION`, `PGMAXPROTOCOLVERSION`,
`PGCHANNELBINDING`, `PGREQUIREAUTH`, and `HOME`. Keys already present in the
DSN win. See [PostgreSQL driver environment](#postgresql-driver-environment).

When `ACP_GOAL_GITHUB_READ_TOKEN_FILE` is empty, the public GitHub reader
clones `http.DefaultTransport`, so a GitHub request reads `HTTP_PROXY`,
`http_proxy`, `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`, `no_proxy`, and
`REQUEST_METHOD`, each defaulting to empty. When the token file is set, that
reader sets `Proxy` to nil and does not read them. The OAuth transport also
leaves `Proxy` nil.

Related: [Goal TLS host](../implementation/ISSUE-GOAL-TLS-HOST.md),
[Goal HTTP contract](../implementation/ISSUE-GOAL-HTTP.md),
[operator install preview](../implementation/ISSUE-GOAL-OPERATOR-PROCESS-ACCEPTANCE.md#download-and-verify-the-non-production-linuxamd64-preview).

## acp-postfault-verify

Enforces the non-production full Golden Path proof boundary. It is read-only
and never issues a Guard Permit, executes a command, starts a Workflow, or
writes a RunIntent.

```sh
go run ./cmd/acp-postfault-verify -h
make build
./bin/acp-postfault-verify -h
```

This binary does not print its flag list. `flag.FlagSet` output is discarded.
`-h`, `--help`, `-help`, and `help` all exit 1 with the fixed stderr line
below and do not read flag files, open PostgreSQL, or dial AgentD. A run that
supplies the required paths does those reads; that is not a help invocation.

```text
POSTFAULT RECOVERY BLOCKED: requires bundle, expected binding, independently signed Head acceptance, trust keys and AgentD mTLS endpoint/certificate/CA/server-name; absence is not a PASS
```

The flags defined by `flags.String` in `cmd/acp-postfault-verify/main.go` are
not in that line. Each is a string with default `""`. The flag package accepts
`-name` and `--name`.

| Name | Type | Default | Description in the `flags.String` call |
| --- | --- | --- | --- |
| `-bundle` | `string` | `""` | externally signed recovery bundle |
| `-expected` | `string` | `""` | original ACP/Runtime/AgentD same-Run binding and pinned Inspect Head |
| `-head-acceptance` | `string` | `""` | independently signed Run/Guard/AgentD Head acceptance envelope |
| `-head-reader-config` | `string` | `""` | private independently provisioned PostgreSQL reader configuration |
| `-trust-dir` | `string` | `""` | out-of-band trusted authority public keys |
| `-agentd-evidence-endpoint` | `string` | `""` | trusted HTTPS AgentD evidence endpoint |
| `-agentd-client-cert` | `string` | `""` | per-tenant mTLS client certificate PEM |
| `-agentd-client-key` | `string` | `""` | per-tenant mTLS client private key PEM (0600) |
| `-agentd-server-ca` | `string` | `""` | trusted AgentD HTTPS server CA PEM |
| `-agentd-server-name` | `string` | `""` | expected AgentD HTTPS server certificate name |

The early error above is returned when parsing fails, when extra arguments
are present, or when `-bundle`, `-expected`, `-head-acceptance`, `-trust-dir`,
`-agentd-evidence-endpoint`, `-agentd-client-cert`, `-agentd-client-key`,
`-agentd-server-ca`, or `-agentd-server-name` is empty. `-head-reader-config`
is not named in that error. `loadHeadReaderConfig` still runs and rejects an
empty or unusable path. `-trust-dir` is expected to contain `runtime.pub`,
`sandbox.pub`, `agentd.pub`, `guard.pub`, and `head-acceptor.pub`.

The command package does not call `os.Getenv` or `os.LookupEnv`. After the
head-reader file validates, `loadHeadReaderConfig` calls `pgxpool.ParseConfig`
on a URL built from that file with `sslmode=disable` and `connect_timeout=5`,
then replaces `TLSConfig`. That `ParseConfig` call reads `PGHOST`, `PGPORT`,
`PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`, `PGAPPNAME`,
`PGCONNECT_TIMEOUT`, `PGSSLMODE`, `PGSSLKEY`, `PGSSLCERT`, `PGSSLCERTMODE`,
`PGSSLSNI`, `PGSSLROOTCERT`, `PGSSLPASSWORD`, `PGSSLNEGOTIATION`,
`PGTARGETSESSIONATTRS`, `PGSERVICE`, `PGSERVICEFILE`, `PGTZ`, `PGOPTIONS`,
`PGMINPROTOCOLVERSION`, `PGMAXPROTOCOLVERSION`, `PGCHANNELBINDING`,
`PGREQUIREAUTH`, and `HOME`. User, password, host, database, `sslmode`, and
`connect_timeout` in that URL override the matching driver variables.

Related: [postfault recovery gate](../implementation/POSTFAULT-RECOVERY-GATE.md),
[AgentD mTLS client](../implementation/G05-AGENTD-MTLS-CLIENT.md). The recovery
guide shows a `go run` example for the flags other than `-head-reader-config`.
The current `run` function still passes `-head-reader-config` to
`loadHeadReaderConfig`.

## agent-control-panel

Operations HTTP service. It exposes liveness, readiness, and service metadata.
Readiness reflects process availability.

```sh
go run ./cmd/agent-control-panel
make build
make run
./bin/agent-control-panel
```

`make build-operations` compiles this program only. `make run` builds and
runs `bin/agent-control-panel`.

`-h`, `-help`, and `--help` print the usage below to stdout and exit 0. They
do not read the environment or listen. The printed text names `-h` and
`-help`. `--help` is accepted by the same flag package and prints the same
usage. The argument `help` is not a help switch: it prints `unexpected
argument: help` and the same usage to stderr and exits 2.

```text
Usage of agent-control-panel:
  agent-control-panel [-version]

With no flags, the process listens on LISTEN_ADDR (default 127.0.0.1:8080).
-h and -help print this usage and exit.

  -version
    	print version, commit, build date, and modified state, then exit
```

| Name as printed | Printed type | Printed default | Description as printed |
| --- | --- | --- | --- |
| `-version` | omitted (`bool`) | omitted (`false`) | print version, commit, build date, and modified state, then exit |

`--version` selects the same flag. `-version` prints the version, commit,
build date, and modified state, then exits without listening or reading the
environment. With no arguments, the process listens. Any other argument exits
2 and does not listen.

| Variable | Default | When it is read |
| --- | --- | --- |
| `LISTEN_ADDR` | `127.0.0.1:8080` when empty | only after flag parsing has selected the listener; `-h` and `-version` do not read it |

No other `os.Getenv` or `os.LookupEnv` call is on this command's path. The
HTTP handler package does not read the environment.

Related: [README local run](../../README.md), [offline preview](OFFLINE-PREVIEW.md).

## PostgreSQL driver environment

`pgxpool.ParseConfig` in module `github.com/jackc/pgx/v5` v5.12.0 calls
`pgconn.ParseConfig`. That function always calls `os.LookupEnv` for:

| Variable | Applied when |
| --- | --- |
| `PGHOST` | set and non-empty |
| `PGPORT` | set and non-empty |
| `PGDATABASE` | set and non-empty |
| `PGUSER` | set and non-empty |
| `PGPASSWORD` | set and non-empty |
| `PGPASSFILE` | set and non-empty |
| `PGAPPNAME` | set and non-empty |
| `PGCONNECT_TIMEOUT` | set and non-empty |
| `PGSSLMODE` | set and non-empty |
| `PGSSLKEY` | set and non-empty |
| `PGSSLCERT` | set and non-empty |
| `PGSSLCERTMODE` | set, including an explicit empty value |
| `PGSSLSNI` | set and non-empty |
| `PGSSLROOTCERT` | set and non-empty |
| `PGSSLPASSWORD` | set and non-empty |
| `PGSSLNEGOTIATION` | set and non-empty |
| `PGTARGETSESSIONATTRS` | set and non-empty |
| `PGSERVICE` | set and non-empty |
| `PGSERVICEFILE` | set and non-empty |
| `PGTZ` | set and non-empty |
| `PGOPTIONS` | set and non-empty |
| `PGMINPROTOCOLVERSION` | set and non-empty |
| `PGMAXPROTOCOLVERSION` | set and non-empty |
| `PGCHANNELBINDING` | set and non-empty |
| `PGREQUIREAUTH` | set and non-empty |

Unset variables are not applied, except that an explicit empty
`PGSSLCERTMODE` is preserved. Merge order in `ParseConfigWithOptions` is
driver defaults, then these variables, then a service file when a service
name is set, then the connection string. The connection string wins.

On non-Windows, driver defaults call `os.UserHomeDir`, which reads `HOME`.
When that succeeds, the default passfile is `$HOME/.pgpass` and the default
service file is `$HOME/.pg_service.conf`. Client certificate defaults under
`$HOME/.postgresql` are used only when those files exist. The Windows source
file reads `APPDATA` for the equivalent paths when that file is compiled.
If the home directory does not resolve, those path defaults are omitted.

When a setting is still empty after the merge, pgx v5.12.0 uses port `5432`,
`sslmode=prefer`, `target_session_attrs=any`, and `channel_binding=prefer`.
The host default is the first existing directory among
`/var/run/postgresql`, `/private/tmp`, and `/tmp`, otherwise `localhost`.
The user default is the OS account name, and only when no user was set by
the connection string, the environment, or a service file. `sslcertmode`
defaults to `allow` when absent.

### Local reviewer grant operator (explicit development profile)

The reviewer permission listener remains read-only. The existing
`acp-authority-api` binary has two separate, one-shot local operator modes:

```sh
make build
./bin/acp-authority-api --local-reviewer-profile-config /private/dev/reviewer-profile.json
./bin/acp-authority-api --local-reviewer-grant-config /private/dev/reviewer-grant.json
```

These modes are restricted to numeric-loopback PostgreSQL, an explicitly
isolated reviewer development database (`acp_reviewer_dev`), or the disposable
Golden Path test database. They do **not** activate the default `acp_dev`
installation. Do not point a local port forward at a production database.
The normal authority listener never receives a writer DSN or OAuth bearer.

The database owner first provisions the existing version-16 catalog, dedicated
non-owner reviewer reader/writer roles, tenant membership and role OIDs.
The private owner profile configuration is:

```json
{
  "schema_version": "acp.local-reviewer-profile.v1",
  "database_url_file": "/private/dev/owner-dsn",
  "schema": "public",
  "bindings": [
    {"Login": "reviewer_writer", "RoleOID": 12345, "Tenant": "tenant-dev", "Writer": true},
    {"Login": "reviewer_reader", "RoleOID": 12346, "Tenant": "tenant-dev"}
  ],
  "writer_login": "reviewer_writer"
}
```

The operator must substitute the actual role OIDs and include all relevant
existing catalog-only readers with their exact tenant bindings. The versioned
migration routines verify the existing narrow ACLs and install stages 17–20
with their original checksums. This is an explicit maintenance cutover, not a
serving migration; use the same bindings for replay. The owner receipt carries
the writer OID and the catalog fingerprint; pass this fingerprint out-of-band
to the restricted writer. A writer cannot self-attest a catalog profile.

The grant configuration uses the following fields. All credential paths and
the configuration file itself are absolute, regular, owned by the invoking
user, and private (0600). The OAuth issuer is a local Keycloak realm, the
Guard evidence origin is numeric loopback TLS, and the bearer comes from
a separately authenticated issuer account, not the Agent's request. In
particular, the recipient and issuer principal must be distinct.

```json
{
  "schema_version": "acp.local-reviewer-grant.v1",
  "database_url_file": "/private/dev/reviewer-writer-dsn",
  "schema": "public",
  "writer_login": "reviewer_writer",
  "writer_oid": 12345,
  "catalog_fingerprint": "<owner-attested SHA-256>",
  "oauth": {
    "issuer": "https://localhost:8443/realms/acp-ci",
    "audience": "acp-control-plane",
    "introspection_client_id": "acp-control-plane",
    "introspection_secret_file": "/private/dev/introspection-secret",
    "ca_file": "/private/dev/oidc-ca.pem"
  },
  "guard": {
    "origin": "https://127.0.0.1:9443",
    "server_spiffe_id": "spiffe://example.org/ns/guard/sa/reviewer-evidence",
    "client_spiffe_id": "spiffe://example.org/ns/acp/sa/formal-reviewer-issuer",
    "ca_file": "/private/dev/guard-ca.pem",
    "certificate_file": "/private/dev/issuer-client.pem",
    "private_key_file": "/private/dev/issuer-client.key"
  },
  "policy_expires_at": "<operator allowlist expiry in UTC>",
  "operator_allowlist": [
    {
      "Issuer": "https://localhost:8443/realms/acp-ci",
      "Subject": "<actual introspected OAuth subject>",
      "ClientID": "<actual issuer client>",
      "PrincipalID": "<issuer ACP principal>",
      "Intent": {
        "TenantID": "tenant-dev",
        "ProjectID": "<actual project>",
        "PrincipalID": "<reviewer ACP principal>",
        "ClientID": "<reviewer membership client>",
        "OperationID": "<actual accepted operation UUID>",
        "ActionHash": "<resolved Guard action SHA-256>",
        "Permission": "approval.decide",
        "PolicyRevision": "<current policy revision>",
        "Command": "issue",
        "ExpiresAt": "<UTC microsecond expiry>"
      }
    }
  ],
  "bearer_file": "/private/dev/issuer-bearer",
  "request_id": "<stable request UUID>",
  "intent": {
    "TenantID": "tenant-dev",
    "ProjectID": "<actual project>",
    "PrincipalID": "<reviewer ACP principal>",
    "ClientID": "<reviewer membership client>",
    "OperationID": "<actual accepted operation UUID>",
    "ActionHash": "<resolved Guard action SHA-256>",
    "Permission": "approval.decide",
    "PolicyRevision": "<current policy revision>",
    "Command": "issue",
    "ExpiresAt": "<UTC microsecond expiry>"
  }
}
```

Supply an exact operator allowlist entry for each issue or revoke command.
A revoke has a new stable request ID and zero `ExpiresAt`. A retry keeps the
same request ID and exact intent, but uses a freshly valid OAuth credential
with `acp:reviewer-grant:manage`. A successful command commits both the grant
and immutable audit before returning its receipt. If the command reports
commit outcome unknown or the response is lost, replay **only that exact
request ID and intent**; do not invent a fresh grant. `historical=true` does
not authorize a review or resurrect a revoked grant. Check current permission
via the independently authenticated Guard reviewer read path. It still
requires a separate Guard approval, risk decision and Permit; these operator
commands never dispatch a tool or publish a business result.

The explicit local bound-review authority listener also accepts
`ACP_LOCAL_EXECUTOR_REGISTRY_FILE=/private/dev/executor-registry.json`.
The file belongs to the independent local deployment operator and has schema
`acp.local-executor-credential-registry.v1`. Its `events` array is ordered
by positive integer revision (starting at 1). Each event contains
`scope` (tenant_id, audience, tool_binding_digest, executor_spiffe_id,
leaf_sha256, trust_root_sha256), `revision`, `status` (ACTIVE or REVOKED),
`not_before` and `expires_at` (UTC microsecond instants within 24 hours).
An initial ACTIVE event authorizes inspection of only that exact certificate
and tool scope. To revoke, the operator atomically replaces the private file
with the original history plus the next REVOKED event for the same scope
and time window. Do not re-enable the same certificate; rotate to a new
leaf with an explicit new ACTIVE record. A missing, unreadable, malformed,
rewritten or truncated observed history fails closed. Guard authenticates
to the existing mTLS reader and separately verifies the executor's real
TLS peer. Each inspection has a maximum 15-second validity; no positive
credential decision is cached.

This local registry is a concrete developer-mode credential lifecycle
boundary, not an automatic SPIFFE issuer or production identity registry.
Its trusted operator controls durable file integrity across restarts;
the process checks append-only continuity during its own lifetime.
