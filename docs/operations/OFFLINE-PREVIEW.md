# ACP offline preview — Linux AMD64

An unsigned development artifact from the Go and PostgreSQL validation
workflow, not a release or a complete Agent deployment. It contains only the
Operations executable, Goal CLI, a synthetic manifest, this guide and build
metadata/checksums. It does not install a database, identity provider, Runtime,
Gateway, Guard, or executor.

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

Open http://127.0.0.1:8080/operations. In a second terminal, run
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
