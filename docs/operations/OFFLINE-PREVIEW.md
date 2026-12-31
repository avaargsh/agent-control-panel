# ACP offline preview — Linux AMD64

An unsigned development artifact from the Go and PostgreSQL validation
workflow, not a release or a complete Agent deployment. It contains only the
Operations executable, Goal CLI, a synthetic manifest, this guide and build
metadata/checksums. It does not install a database, identity provider, Runtime,
Gateway, Guard, or executor.

## Verified source and download

The accepted [main run 52963931418](https://github.com/avaargsh/agent-control-panel/actions/runs/52963931418)
produced the [offline preview artifact](https://github.com/avaargsh/agent-control-panel/actions/runs/52963931418/artifacts/18329912517)
for tested source `6d8e5e28d49814893bf19aedb05711990a4d9f64` (tree
`73df8ce2783d4966290781ee918cf7d2690c3bf9`):

- GitHub wrapper ZIP SHA-256: `dfd322da1777a6c94044247560ca1cf4829ad4a0849971dc2709baa2d0cd1532`.
- Inner `.tar.gz` SHA-256: `18593c065a5517eae19f720de3f9015549dac7789632a6ab3813ac4ed86f0a78`.
- GitHub artifact expires 2027-01-07 12:29 UTC and requires signed-in repository access.

These are exact accepted source/byte identities, not a release signature.
The earlier [main run 51518827024](https://github.com/avaargsh/agent-control-panel/actions/runs/51518827024)
for source `d23f34067660b11b832945c5bca73188e25cb2a0` is historical
acceptance evidence; its download expired 2026-12-31 05:39 UTC.

If the current artifact is expired or inaccessible, choose a newer explicitly
accepted artifact and verify its own source/digests, or run this pinned
source fallback. The source command checks the clean checkout, builds the two
offline binaries with Go 1.27.5, verifies the synthetic Goal and read-only
Operations behavior, and stops the process it starts:

```sh
trusted_source_sha=6d8e5e28d49814893bf19aedb05711990a4d9f64
git clone https://github.com/avaargsh/agent-control-panel.git
cd agent-control-panel
git checkout --detach "$trusted_source_sha"
export GOTOOLCHAIN=local
python3 -B deploy/dev/offline-preview.py source --expect-source "$trusted_source_sha" --json
```

For an interactive instance, retain a verified installation with
`--extract-to` as described below. The source build is not byte-identical to
the CI archive and does not provide the native Runtime or a completed Run.

## Source first run

When a trusted clean public checkout contains the `source` command, the
local first-run path uses the same Goal and Operations verifiers as the
downloaded archive. Use your independently selected full Git SHA, not a
moving branch name. It requires Linux/amd64, Python 3.9+, Git, make, and the
local Go SDK satisfying `go.mod` (CI pins Go 1.27.5).

```sh
python3 -B deploy/dev/offline-preview.py source --expect-source "$trusted_source_sha" --json
```

Only the two allowlisted offline binaries are built in private temporary
storage, with local SDK and read-only modules; dependency downloads can
require network access. Use a fresh checkout without untracked or ignored files;
the verifier compares every tracked regular file's bytes and executable bit
to the pinned Git tree before and after building, in addition to Go VCS metadata.
The JSON receipt reports source/tree, version, Goal proposal SHA and
`owned_process_stopped=true` only after the existing independent checks.
No admission, Runtime, database, model or tool call is made. This is not
a signed release or a byte-identical download.

To retain only the verified offline payload in a separate directory:

```sh
parent="$(mktemp -d)"
python3 -B deploy/dev/offline-preview.py source --expect-source "$trusted_source_sha" \
  --extract-to "$parent" --json
```

Use the reported installation path to start its Operations binary with
`LISTEN_ADDR=127.0.0.1:0 bin/agent-control-panel` and stop it with Ctrl-C.
Existing target directories are rejected instead of overwritten. Source or
toolchain failures are structured diagnostics; fix the identified
prerequisites rather than changing permissions or skipping identity checks.
The default command verifies and discards its temporary copy.

## Agent-assisted verification (Python 3.9+ on Linux/amd64)

Use the trusted checkout’s `deploy/dev/offline-preview.py` to check the
exact archive before executing it. Record the full tested commit and trusted
archive SHA-256 from the verified GitHub artifact; the outer ZIP must first
match its digest in GitHub. The verifier refuses unexpected layout, links,
wrong source/digest, mismatched checksums, and existing extraction directories.

```sh
# Set these three values from the trusted artifact, not from an untrusted archive.
python3 -B deploy/dev/offline-preview.py doctor --archive "$archive" \
  --expect-source "$tested_commit" --expect-sha256 "$archive_sha256" --json
python3 -B deploy/dev/offline-preview.py verify --archive "$archive" \
  --expect-source "$tested_commit" --expect-sha256 "$archive_sha256" --json
```

`doctor` reads the verified package and platform without executing binaries.
`verify` extracts privately, runs the actual synthetic Goal proposal and
Operations health/metadata/read-only boundary, rejects an invalid Goal,
terminates only its own process, and confirms the listener stopped. It returns
one JSON object with stable check codes and `business_verification`,
`dispatch=false`, `production=false`. No Runtime or protected effect is invoked.
Use `--extract-to` with a new, existing, operator-owned private parent to retain
an installation after verification; it will not overwrite an existing package.

## Verify and open the preview

Download both the archive and matching checksum from the same successful CI
run. Replace the example name with the actual archive basename:

```sh
archive=acp-offline-preview-REPLACE_WITH_TESTED_COMMIT-linux-amd64.tar.gz
sha256sum -c "$archive.sha256"
tar -xzf "$archive"
cd "${archive%.tar.gz}"
sha256sum -c SHA256SUMS
cat BUILD-INFO.txt
bin/agent-control-panel -version
```

Compare the tested commit and source head to the CI run. A PR artifact may
represent the synthetic merge commit, distinct from the source head.
For previews built with metadata injection, the Operations version is
`preview-<tested_commit>` and its build date is the UTC build start time.
Both must match `preview_version` and `build_date` in BUILD-INFO.txt.
Older previews may report `devel` and `unknown`. The Goal CLI is bound
by its embedded VCS revision, not the Operations version flag.
The timestamp is not a reproducible-build or release-signature claim.
Checksums verify bytes, not publisher authenticity. Only use a trusted CI run.

No Go SDK or source checkout is required. Start Operations on loopback:

```sh
LISTEN_ADDR=127.0.0.1:8080 bin/agent-control-panel
```

Open http://127.0.0.1:8080/operations. Choose System, Light or Dark appearance;
the request-local choice is not stored in cookies or browser storage. The page
shows real process readiness and explicitly identifies disconnected or unchecked
capabilities. The synthetic Goal instructions are CLI guidance, not a button
that submits or starts a task. In a second terminal, run
`curl --fail --silent http://127.0.0.1:8080/api/v1/meta`. Readiness is for this
HTTP process only. Stop it with Ctrl-C. Do not expose it on a public interface.

## Prepare the bundled synthetic Goal

From the extracted directory:

```sh
bin/acp-goal prepare --file docs/examples/issue-goal.example.json > proposal.json
bin/acp-goal prepare --file - < docs/examples/issue-goal.example.json > proposal-stdin.json
cmp proposal.json proposal-stdin.json
```

A successful comparison is silent. The example is synthetic; the prepare
command requires no network, credentials or database. It creates a validated
local proposal, not an admitted RunIntent or an executed task. No GitHub write,
model call, permission grant, or protected effect occurs. The CLI has other
commands which are outside this offline preview; do not invoke them without a
separately configured, authorized service.

For a real development stack or authenticated admission, return to the
repository documentation at the exact recorded revision. This archive is not a
production installer or execution acceptance.
