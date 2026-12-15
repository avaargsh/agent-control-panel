#!/usr/bin/env python3
"""Read-only P0 PR merge preflight; never issues APPROVE, merge or a provider action.

An ALLOW means *only* that queried GitHub metadata meets these stricter
preconditions at the specified source/target SHA. Server branch Ruleset and
human operational authorization remain separate authorities. Failure to read
any required live fact MUST produce a nonzero exit.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

SHA = re.compile(r"^[0-9a-f]{40}$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SCOPED_SANDBOX = frozenset((81, 83, 84, 102))
PRODUCTION_GATE = 91
# Source-pinned stacked lineage, never inferred from a child retarget alone.
STACK_PARENTS = {
    83: (81, "a2b6ea8b040180760e81273f16206e0742e86274"),
    84: (83, "b2bfa21277621d5af0463329b5d19974a59ee00b"),
    102: (84, "e9d74571b16d1c994037bdb7e13b3af4cfa5ba50"),
}


def evaluate(state, *, expected_head, expected_main=None):
    """Return concrete NO-GO reasons from a source-typed GitHub API snapshot.

    This pure function is deterministic for tests; caller-supplied snapshots
    are NOT trusted release attestations. Only the live REST collector can
    supply operational inputs, and even then no release action is taken.
    """
    errors = []
    if not isinstance(state, dict):
        return ["missing authenticated GitHub state"]
    if not isinstance(expected_head, str) or not SHA.fullmatch(expected_head):
        errors.append("invalid expected source HEAD")
    pr = state.get("pr") or {}
    branch = state.get("branch") or {}
    protection = state.get("protection") or {}
    reviews = state.get("reviews")
    checks = state.get("checks")
    number = pr.get("number")
    source_head = (pr.get("head") or {}).get("sha")
    base = pr.get("base") or {}
    main_sha = (branch.get("commit") or {}).get("sha")

    if number == PRODUCTION_GATE:
        errors.append("PR #91 real same-Run four-authority postfault/physical evidence remains independently BLOCKED")
    elif number not in SCOPED_SANDBOX:
        errors.append("PR is outside the pinned non-dispatch Sandbox review scope")
    if number in STACK_PARENTS:
        parent_number, expected_parent_head = STACK_PARENTS[number]
        parent = state.get("stack_parent") or {}
        parent_head = (parent.get("head") or {}).get("sha")
        parent_base = (parent.get("base") or {}).get("ref")
        merged_sha = parent.get("merge_commit_sha")
        if (parent.get("number") != parent_number or parent.get("merged") is not True or
                parent_head != expected_parent_head or parent_base != "main" or
                not isinstance(merged_sha, str) or not SHA.fullmatch(merged_sha) or
                parent.get("on_current_main") is not True):
            errors.append(
                f"stack parent #{parent_number} exact reviewed HEAD must already"
                " be merged into current main with verified commit ancestry"
            )

    if pr.get("state") != "open" or pr.get("merged") is not False:
        errors.append("PR is not verified open and unmerged")
    if pr.get("draft") is not False:
        errors.append("draft PR is not promotion-ready")
    if source_head != expected_head or not isinstance(source_head, str) or not SHA.fullmatch(source_head):
        errors.append("source HEAD differs from expected exact review commit")
    if base.get("ref") != "main" or branch.get("name") != "main":
        errors.append("PR must target main, never a stacked feature parent")
    if not isinstance(main_sha, str) or not SHA.fullmatch(main_sha) or base.get("sha") != main_sha:
        errors.append("PR base SHA does not equal current main")
    if expected_main is not None and main_sha != expected_main:
        errors.append("current main advanced from the reviewed target SHA")
    if branch.get("protected") is not True:
        errors.append("main is not verified protected")

    # Branch protection, strict status checks and unresolved change requests
    # remain hard gates. Independent human approval counts are advisory, not
    # a separate synthetic requirement imposed by this script.
    statuses = protection.get("required_status_checks") or {}
    resolution = protection.get("required_conversation_resolution") or {}
    if not statuses:
        errors.append("missing authoritative main protection API / status requirements")
    if (protection.get("enforce_admins") or {}).get("enabled") is not True:
        errors.append("main protection allows administrator bypass")
    if resolution.get("enabled") is not True:
        errors.append("main protection does not require conversation resolution")
    if statuses.get("strict") is not True:
        errors.append("main protected checks are not strict on current base")

    # GitHub's required_status_checks.checks may pin the required check to
    # a specific GitHub App. A same-named check from ANOTHER app must never
    # satisfy that rule, nor mask the pinned app's failed/successful result.
    # app_id=-1 or a legacy contexts-only requirement is intentionally
    # source-unbound because that is how the repository rule is configured.
    required_checks = statuses.get("checks")
    required = []
    if isinstance(required_checks, list) and required_checks:
        for item in required_checks:
            if not isinstance(item, dict) or not isinstance(item.get("context"), str) or not item["context"]:
                errors.append("invalid required check source binding")
                continue
            required.append((item["context"], item.get("app_id")))
    else:
        required = [(c, None) for c in statuses.get("contexts", [])
                    if isinstance(c, str) and c]
    contexts = [name for name, _ in required]
    if not contexts or len(set(contexts)) != len(contexts):
        errors.append("no unambiguous required job check contexts are configured")

    # Later COMMENTED/PENDING reviews are not decisive. A previous
    # CHANGES_REQUESTED remains blocking until an explicit APPROVED or
    # DISMISSED review supersedes it, never merely a normal comment.
    latest_decisive = {}
    if not isinstance(reviews, list):
        errors.append("missing complete PR review history")
        reviews = []
    for r in reviews:
        state_name = r.get("state") if isinstance(r, dict) else None
        if state_name in ("COMMENTED", "PENDING"):
            continue
        if state_name not in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            errors.append("malformed review state")
            continue
        user = r.get("user")
        login = user.get("login") if isinstance(user, dict) else None
        if not isinstance(login, str) or not login or any(c.isspace() for c in login):
            errors.append("malformed review actor")
            continue
        latest_decisive[login.lower()] = r
    for login, record in latest_decisive.items():
        if record.get("state") == "CHANGES_REQUESTED":
            errors.append("unresolved review requests changes from " + login)

    if not isinstance(checks, list):
        errors.append("missing complete exact-HEAD check runs")
        checks = []
    for context, app_id in required:
        if app_id is not None and (type(app_id) is not int or
                                   (app_id != -1 and app_id <= 0)):
            errors.append("invalid required check app binding: " + context)
            continue
        candidate = None
        seen_check_ids = set()
        for c in checks:
            if not isinstance(c, dict) or c.get("name") != context:
                continue
            if app_id not in (None, -1):
                app = c.get("app")
                if not isinstance(app, dict) or app.get("id") != app_id:
                    continue
            check_id = c.get("id")
            if type(check_id) is not int or check_id <= 0:
                errors.append("malformed exact-HEAD check run: " + context)
                continue
            if check_id in seen_check_ids:
                errors.append("duplicate exact-HEAD check run ID: " + context)
                continue
            seen_check_ids.add(check_id)
            if candidate is None or check_id > candidate["id"]:
                candidate = c
        if (candidate is None or candidate.get("head_sha") != source_head or
                candidate.get("status") != "completed" or
                candidate.get("conclusion") != "success"):
            errors.append("missing, stale, skipped or failing required check: " + context)
    return errors


def _get_json(repo, path, token):
    url = "https://api.github.com/repos/" + repo + path
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Authorization": "Bearer " + token,
        "User-Agent": "acp-p0-readonly-merge-preflight",
    })
    with urllib.request.urlopen(request, timeout=15) as resp:
        return json.load(resp)


def _all_pages(repo, path, token, key=None):
    found = []
    for page in range(1, 21):
        sep = "&" if "?" in path else "?"
        data = _get_json(repo, f"{path}{sep}per_page=100&page={page}", token)
        chunk = data.get(key) if key else data
        if not isinstance(chunk, list):
            raise ValueError("unexpected paginated GitHub response")
        found.extend(chunk)
        if len(chunk) < 100:
            return found
    raise ValueError("GitHub pagination exceeded bound; no partial approval")


def collect_live(repo, number, token):
    """Fetch independent REST authorities; no user-supplied JSON fallback."""
    pr = _get_json(repo, f"/pulls/{number}", token)
    branch = _get_json(repo, "/branches/main", token)
    protection = _get_json(repo, "/branches/main/protection", token)
    reviews = _all_pages(repo, f"/pulls/{number}/reviews", token)
    checks = _all_pages(repo, f"/commits/{pr['head']['sha']}/check-runs", token, key="check_runs")
    # GitHub's retarget operation does not establish dependency closure.
    # Verify the exact reviewed parent PR was merged into main, and compare
    # its real merge commit against the current main commit ancestry.
    parent = None
    if number in STACK_PARENTS:
        parent_number, _ = STACK_PARENTS[number]
        parent = _get_json(repo, f"/pulls/{parent_number}", token)
        merge_sha = parent.get("merge_commit_sha")
        main_sha = (branch.get("commit") or {}).get("sha")
        parent["on_current_main"] = False
        if parent.get("merged") is True and isinstance(merge_sha, str) and SHA.fullmatch(merge_sha):
            compare = _get_json(repo, f"/compare/{merge_sha}...{main_sha}", token)
            parent["on_current_main"] = (
                (compare.get("merge_base_commit") or {}).get("sha") == merge_sha
                and compare.get("behind_by") == 0
            )
    return {
        "stack_parent": parent,
        "pr": pr, "branch": branch, "protection": protection,
        "reviews": reviews, "checks": checks,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only strict P0 merge preflight; no merge API")
    parser.add_argument("--repository", required=True, help="owner/repository")
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--expected-head", required=True, help="full reviewed feature SHA")
    parser.add_argument("--expected-main", required=True, help="full reviewed main SHA")
    args = parser.parse_args(argv)
    if (not REPO.fullmatch(args.repository) or args.pr < 1 or
            not SHA.fullmatch(args.expected_head) or not SHA.fullmatch(args.expected_main)):
        print("P0_MERGE_READINESS=BLOCKED: invalid pinned live request", file=sys.stderr)
        return 2
    token = os.environ.get("ACP_GOVERNANCE_READ_TOKEN")
    if not token:
        print("P0_MERGE_READINESS=BLOCKED: no separately authorized read-only governance token", file=sys.stderr)
        return 2
    try:
        state = collect_live(args.repository, args.pr, token)
        reasons = evaluate(state, expected_head=args.expected_head, expected_main=args.expected_main)
    except (OSError, ValueError, KeyError, TypeError, urllib.error.HTTPError) as err:
        # 401/403/404/rate limit or malformed API is never an empty review
        # list and never a PASS. Never print response bodies or bearer tokens.
        print("P0_MERGE_READINESS=BLOCKED: live GitHub governance authority inaccessible or incomplete", file=sys.stderr)
        return 2
    if reasons:
        for reason in reasons:
            print("BLOCKED: " + reason, file=sys.stderr)
        print("P0_MERGE_READINESS=BLOCKED", file=sys.stderr)
        return 1
    print("P0_MERGE_PREFLIGHT=ELIGIBLE_AT_PINNED_SHA_ONLY; NO_MERGE_OR_PRODUCTION_AUTHORIZATION")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
