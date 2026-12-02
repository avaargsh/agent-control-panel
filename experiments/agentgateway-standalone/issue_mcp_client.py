"""One-attempt MCP read probe for the disposable public Issue only."""
import argparse
import asyncio
import json
import re
from urllib.parse import urlsplit

ISSUE_URL = "https://github.com/avaargsh/tmp/issues/1"
ISSUE_ID = 6669115673
SCHEMA = "acp.github-issue-snapshot/v1"


def selectors(issue_url, digest):
    if issue_url != ISSUE_URL or not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("invalid disposable Issue selectors")
    return {"issue_url": issue_url, "digest": digest}


def unique_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def project_snapshot(raw, expected):
    if len(raw) > 4096:
        raise ValueError("oversized Issue snapshot")
    result = unique_json(raw)
    if not isinstance(result, dict) or set(result) != {"schema", "issue_url", "issue_id", "issue_snapshot_digest", "updated_at"}:
        raise ValueError("invalid Issue snapshot shape")
    if (result["schema"] != SCHEMA or result["issue_url"] != ISSUE_URL
            or type(result["issue_id"]) is not int or result["issue_id"] != ISSUE_ID
            or result["issue_snapshot_digest"] != expected
            or not isinstance(result["updated_at"], str) or not result["updated_at"]):
        raise ValueError("Issue snapshot differs from admitted source")
    return {"issue_snapshot_digest": expected}


def route(url):
    parsed = urlsplit(url)
    if not parsed.port or url != f"http://127.0.0.1:{parsed.port}/mcp":
        raise ValueError("invalid disposable Gateway route")
    return url


async def read(url, issue_url, digest):
    args = selectors(issue_url, digest)
    url = route(url)
    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.types import TextContent

    async with asyncio.timeout(12):
        async with httpx.AsyncClient(trust_env=False, timeout=10) as hc:
            async with streamable_http_client(url, http_client=hc, terminate_on_close=False) as (rx, tx, _):
                async with ClientSession(rx, tx) as client:
                    await client.initialize()
                    tools = (await client.list_tools()).tools
                    names = [t.name for t in tools if t.name in ("issue_snapshot", "isolated_issue_snapshot", "isolated-issue_snapshot")]
                    if len(names) != 1:
                        raise ValueError("missing or ambiguous Issue MCP tool")
                    result = await client.call_tool(names[0], arguments=args)
                    if result.isError or len(result.content) != 1 or not isinstance(result.content[0], TextContent):
                        raise ValueError("Issue MCP observation not confirmed")
                    raw = result.content[0].text
                    if len(raw) > 256 or unique_json(raw) != {"issue_snapshot_digest": digest}:
                        raise ValueError("Issue MCP digest mismatch")
                    return {"issue_snapshot_digest": digest}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--issue-url", required=True)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args()
    try:
        result = asyncio.run(read(args.url, args.issue_url, args.digest))
    except Exception:
        raise SystemExit("disposable Issue MCP observation not confirmed") from None
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
