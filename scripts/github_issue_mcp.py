#!/usr/bin/env python3
"""Minimal stdio MCP server for GitHub Issue write operations.

Uses a fine-grained PAT from `GITHUB_ISSUE_TOKEN` (env or logcontrol.env).
No secrets are stored in this file or in MCP client config.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_ENV_FILE = Path("/Users/yxiao/cloudflare/edgeone-control/logcontrol.env")
DEFAULT_OWNER = "gcp91020"
DEFAULT_REPO = "edge-probe-demo"
API_BASE = "https://api.github.com"
SERVER_NAME = "edge-probe-github-issues"
SERVER_VERSION = "1.0.0"


class GitHubError(RuntimeError):
    pass


def load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[len("export ") :].strip()
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def resolve_token() -> str:
    for key in ("GITHUB_ISSUE_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    load_env_file(DEFAULT_ENV_FILE)
    for key in ("GITHUB_ISSUE_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    raise GitHubError(
        "No GitHub token found. Add `export GITHUB_ISSUE_TOKEN=<fine-grained PAT>` "
        "to /Users/yxiao/cloudflare/edgeone-control/logcontrol.env with "
        "Issues: Read and write on gcp91020/edge-probe-demo."
    )


def api_request(method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, Any, dict]:
    token = resolve_token()
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"{API_BASE}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"{SERVER_NAME}/{SERVER_VERSION}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            body = json.loads(raw) if raw.strip() else {}
            return resp.status, body, dict(resp.headers)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            body = {"message": raw[:400]}
        msg = body.get("message", str(e)) if isinstance(body, dict) else str(e)
        hint = ""
        if e.code == 403 and "Resource not accessible by integration" in str(msg):
            hint = " | Token lacks Issues write permission; use a fine-grained PAT with Issues: Read and write."
        raise GitHubError(f"GitHub API {method} {path} -> HTTP {e.code}: {msg}{hint}") from None
    except urllib.error.URLError as e:
        raise GitHubError(f"GitHub API network error: {e.reason}") from None


def _issue_path(args: dict[str, Any], suffix: str = "") -> str:
    owner = str(args.get("owner") or DEFAULT_OWNER)
    repo = str(args.get("repo") or DEFAULT_REPO)
    number = args.get("issue_number")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise GitHubError("issue_number must be a positive integer")
    return f"/repos/{owner}/{repo}/issues/{number}{suffix}"


TOOLS = [
    {
        "name": "get_issue",
        "description": "Read a GitHub Issue's state, title, and comment count.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string", "default": DEFAULT_OWNER},
                "repo": {"type": "string", "default": DEFAULT_REPO},
                "issue_number": {"type": "integer", "minimum": 1},
            },
            "required": ["issue_number"],
        },
    },
    {
        "name": "add_issue_comment",
        "description": "Post a Markdown comment to a GitHub Issue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string", "default": DEFAULT_OWNER},
                "repo": {"type": "string", "default": DEFAULT_REPO},
                "issue_number": {"type": "integer", "minimum": 1},
                "body": {"type": "string", "minLength": 1},
            },
            "required": ["issue_number", "body"],
        },
    },
    {
        "name": "close_issue",
        "description": "Optionally post a brief comment, then close a GitHub Issue as completed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string", "default": DEFAULT_OWNER},
                "repo": {"type": "string", "default": DEFAULT_REPO},
                "issue_number": {"type": "integer", "minimum": 1},
                "body": {"type": "string", "description": "Optional brief comment before closing"},
                "state_reason": {
                    "type": "string",
                    "enum": ["completed", "not_planned", "duplicate"],
                    "default": "completed",
                },
            },
            "required": ["issue_number"],
        },
    },
]


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "get_issue":
            _, body, _ = api_request("GET", _issue_path(args))
            text = json.dumps(
                {
                    "number": body.get("number"),
                    "state": body.get("state"),
                    "state_reason": body.get("state_reason"),
                    "title": body.get("title"),
                    "comments": body.get("comments"),
                    "html_url": body.get("html_url"),
                },
                ensure_ascii=False,
            )
        elif name == "add_issue_comment":
            body_text = str(args.get("body") or "").strip()
            if not body_text:
                raise GitHubError("body must not be empty")
            _, body, _ = api_request("POST", _issue_path(args, "/comments"), {"body": body_text})
            text = json.dumps(
                {"comment_id": body.get("id"), "html_url": body.get("html_url")},
                ensure_ascii=False,
            )
        elif name == "close_issue":
            body_text = str(args.get("body") or "").strip()
            if body_text:
                api_request("POST", _issue_path(args, "/comments"), {"body": body_text})
            reason = str(args.get("state_reason") or "completed")
            _, body, _ = api_request(
                "PATCH", _issue_path(args), {"state": "closed", "state_reason": reason}
            )
            text = json.dumps(
                {
                    "number": body.get("number"),
                    "state": body.get("state"),
                    "state_reason": body.get("state_reason"),
                    "html_url": body.get("html_url"),
                },
                ensure_ascii=False,
            )
        else:
            raise GitHubError(f"Unknown tool: {name}")
        return {"content": [{"type": "text", "text": text}], "isError": False}
    except GitHubError as e:
        return {"content": [{"type": "text", "text": str(e)}], "isError": True}


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        version = params.get("protocolVersion") or "2025-06-18"
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": call_tool(str(params.get("name") or ""), params.get("arguments") or {}),
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


def check_auth() -> int:
    try:
        _, user, headers = api_request("GET", "/user")
        _, repo, _ = api_request("GET", f"/repos/{DEFAULT_OWNER}/{DEFAULT_REPO}")
        print("login =", user.get("login"))
        print("x-oauth-scopes =", headers.get("X-OAuth-Scopes") or headers.get("x-oauth-scopes") or "<fine-grained PAT>")
        print("repo_permissions =", repo.get("permissions"))
        return 0
    except GitHubError as e:
        print("AUTH CHECK FAILED:", e, file=sys.stderr)
        return 1


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--check-auth":
        return check_auth()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
