# Enterprise Agent Infrastructure | System map

**One control plane, separate execution and authorization authorities.**  
A self-hosted development portfolio focused on durable execution, isolation, recovery, evidence and Kubernetes compute. The current architecture is frozen; the goal is reproducible installation, operation, recovery and a live demonstration, not more features.

## System at a glance

```mermaid
flowchart LR
  U["Operator / CLI"] --> ACP["ACP<br/>Tenant · Goal · RunIntent"]
  ACP --> RT["Agent Runtime<br/>Run · Workflow · recovery"]
  RT --> T["Temporal<br/>Workflow history"]
  RT --> PG["PostgreSQL<br/>durable journals / projections"]
  RT --> G["EngageGuard<br/>Permit · approval"]
  G --> E["Trusted executor<br/>protected effect"]
  RT --> S["Sandbox journal / AgentD<br/>lease · command · inspect"]
  S -. "provider integration to verify" .-> C["CubeSandbox"]
  S -. "compute lease boundary" .-> CCP["Compute Control Panel<br/>Kubernetes resources"]
  RT --> V["Result / evidence"]
  E --> V
  S --> V
  V --> ACP
```

Arrows describe existing responsibility boundaries and the remaining integration gates; dotted arrows are **not** proof of a live provider connection. Evidence precedes the claim.

| Component | What it owns / 负责什么 | Reproducible entry or current evidence |
|---|---|---|
| [ACP](https://github.com/avaargsh/agent-control-panel) | Tenant/Project, Agent/Release, identity and RunIntent; only upper control plane | [Source first run](../operations/OFFLINE-PREVIEW.md#source-first-run), [native install](../../deploy/dev/EXECUTION-INSTALL.md), [Go/PG and source CI](https://github.com/avaargsh/agent-control-panel/actions/runs/51581814378). Lost ACK and stale-executor fencing are the priority acceptance cases. |
| [Agent Runtime](https://github.com/avaargsh/agent-runtime) | Canonical Run, Temporal coordination, checkpoints and recovery | [Reliability acceptance](https://github.com/avaargsh/agent-runtime/blob/4b5dd75ec41c0877e3fe08fc2dd7bfb07c4e8248/docs/RELIABILITY-ACCEPTANCE.md), [PG/Runtime CI](https://github.com/avaargsh/agent-runtime/actions/runs/51625234826). |
| [EngageGuard](https://github.com/avaargsh/EngageGuard) | Permit, approval and protected-effect authorization | [Local reference](https://github.com/avaargsh/EngageGuard/blob/0c160fbf03b2e3f1a4a6e4f50c25ed5df7189641/docs/local-reference-install.md), [PG and authorization CI](https://github.com/avaargsh/EngageGuard/actions/runs/51615308360). Permit replay and approval-parameter consistency are acceptance targets. |
| [Sandbox journal / AgentD](../../services/sandbox-journal/README.md) | Lease and command journal; inspection and terminal evidence | Existing sandbox-owned journal and inspect paths; [provider boundary](ADR-004-COMPUTE-AND-SANDBOX-BOUNDARY.md). Live CubeSandbox provisioning, network path and recovery are not yet verified. |
| [Compute Control Panel](https://github.com/avaargsh/compute-control-panel) | Provider/Pool/Workload/Allocation authority; scoped compute observations | [Read-only first run](https://github.com/avaargsh/compute-control-panel/pull/367). Synthetic GPU reports are not physical measurements. Compute lease and actual reclaim remain acceptance targets. |
| [SRE Agent](https://github.com/avaargsh/sre-agent) | Read-only incident investigation and evidence verification | [Source preview](https://github.com/avaargsh/sre-agent/pull/185). Endpoint replay is synthetic; cross-service demonstration and live Kind acceptance remain distinct. |

## Five-minute reviewer path / 面试官体验路线

1. Read the ownership boundaries above; start with ACP's [source first run](../operations/OFFLINE-PREVIEW.md#source-first-run). From a clean independently trusted checkout, use the documented pinned source command. It builds and verifies a local read-only Operations page and synthetic Goal preparation, then stops its own listener.
2. Follow the [native execution install guide](../../deploy/dev/EXECUTION-INSTALL.md) when PostgreSQL and Temporal are available. Default mode is non-dispatch; it does not authorize model or tool effects.
3. Demonstrate a recorded authorized **read-only** investigation, and explain the recovery invariant: an uncertain external result is reconciled, not blindly executed again. Show exact source, version, test environment, observed state, verification receipt and cleanup. Do not claim live CubeSandbox, physical GPU verification or production acceptance without their own evidence.

**Acceptance bar / 验收:** install → run → recover → demonstrate. Each receipt must identify commit, environment, actual action and result, failure/negative case, and stop/cleanup. Local, hosted, synthetic and production evidence are distinct.

This is a map of the existing development baseline, not a new architecture, a general release or a production certification. For more detail, see [domain ownership](DOMAIN-OWNERSHIP.md) and the [architecture baseline](BASELINE.md).
