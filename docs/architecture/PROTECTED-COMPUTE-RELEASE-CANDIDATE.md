# Protected compute release authority candidate

Status: **proposed / not mounted / no production authorization**.

Reuse the ACP protected-workspace content-addressed file reader and strict JSON
decoder, the existing ReleaseToolBinding tuple digest, CapabilityContract
digest mapping, and original Run admission Snapshot. The candidate is an
isolated protected mutation profile, not an extension of the read-only SRE
publisher or its three-capability allowlist.

The proposed bounded lifecycle release schema is
`acp.protected-compute-release.candidate.v2`. It requires tenant/project,
agent/release, policy revision, validity (at most 15 minutes), mandatory approval,
one or both of `compute.workload.create` and `compute.workload.delete` version
1.0.0, protected_write, guard_permit_once, tenant scope and a distinct immutable tool
tuple for each capability with audience compute-control-panel. The original admitted input must
declare objective protected_compute and a nonempty, unique, ordered operation_kinds array
(CREATE, DELETE, or both). Every requested operation must exist in the release; a selected operation
must be declared by the original input. Each gets its own Decision, approval and Permit. This
does not authorize any particular resource request: Guard and CCP still need
to compare the independently resolved exact normalized intent digest and
correlation. Only the direct Runtime owner `agent-runtime/run/<RunID>` is in
scope; a SandboxClaim must have independent claim-to-Run evidence before a
later contract can support it. The supplied Snapshot and original input must
come from the existing live admission/catalog query; the helper does not
perform that query, authenticate a remote peer or prove live revocation.

The existing publisher still rejects this profile. No new HTTP route, registry
entry, authorization grant, approval, Permit, dispatch or signed publication
is emitted. The schema, concrete input/output schema bytes (tests use synthetic
object schemas), tool tuple and admission semantics need owner ratification.
A new trusted caller must use current admission/catalog, mTLS identity,
independent Guard ActionRequest resolution, approval/risk/credential checks,
and exact CCP request/operation correlation before effect. See the qualified
CCP/Guard candidate interop (CCP 4fee0bb, Guard 9514152) for data-level evidence,
not authorization evidence.
