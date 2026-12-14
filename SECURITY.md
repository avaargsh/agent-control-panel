# Security

## Status

This repository is a pre-release preview. The [README](README.md) states that the three prebuilt packages are short-lived, unsigned Linux/amd64 CI previews, not production releases. Checksums are integrity checks, not publisher signatures. No preview provides a complete authorized business execution stack.

The [local Compose stack](deploy/dev/README.md) starts read-only Operations and private PostgreSQL. It is not an Agent task execution installation. The source-build helpers in the README are for a local checkout. They are not a production deployment, and they do not show database connectivity or end-to-end execution readiness. The operations HTTP service exposes GET endpoints only. The README states that the component table does not establish a production deployment or authorize Runtime dispatch, protected effects, or provider mutations. Readiness confirms the local HTTP process is available, not database connectivity or end-to-end execution readiness.

## Reporting a vulnerability

Report a suspected vulnerability privately through GitHub private vulnerability reporting for this repository. On the [Security tab](https://github.com/avaargsh/agent-control-panel/security), choose **Report a vulnerability**. That opens a private Security Advisory:

https://github.com/avaargsh/agent-control-panel/security/advisories/new

GitHub documents the flow in [Privately reporting a security vulnerability](https://docs.github.com/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability).

Do not open a public issue, pull request, or discussion for a suspected vulnerability. Do not post exploit details, proof-of-concept steps, or crash inputs in any public place. Do not paste tokens, OAuth secrets, DSNs with passwords, private keys, or tenant data.

If that private form is unavailable, do not switch to a public issue. This repository does not publish a security email address. A maintainer enables private vulnerability reporting in the repository code security settings.

An install or run problem on a documented path is not a vulnerability report. Use `.github/ISSUE_TEMPLATE/bug_report.yml` for the Offline preview, the Goal install preview, the Native application install preview, the local Compose stack, and the source build.

## In scope

Defects in this repository's code and in the preview and development paths named above. As the README describes it, this repository owns Tenant and Project scope, Agent and Release configuration, SessionIdentity, and durable RunIntent admission. Agent Runtime owns execution, retries, and recovery. EngageGuard owns approvals and protected effects. External query executors retain authority over query execution. Sandbox and compute providers manage execution infrastructure.

## Not provided

This repository does not provide production support, a service-level agreement, or signed releases. The README describes the prebuilt packages as unsigned CI previews, not production releases.
