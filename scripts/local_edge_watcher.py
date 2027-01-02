import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_AGENTAPI = "/Users/yxiao/.gemini/antigravity/bin/agentapi"
DEFAULT_REPO_SLUG = "gcp91020/edge-probe-demo"
DEFAULT_STATE_FILE = ".local_watch_state.json"
GIT_BIN = shutil.which("git") or "/usr/bin/git"


def load_state(state_path: Path) -> dict:
    if not state_path.exists():
        return {"last_seen_probe_ts": None, "diagnosed_keys": []}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("invalid state")
        data.setdefault("last_seen_probe_ts", None)
        data.setdefault("diagnosed_keys", [])
        return data
    except Exception:
        return {"last_seen_probe_ts": None, "diagnosed_keys": []}


def save_state(state_path: Path, state: dict) -> None:
    state["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
    state["diagnosed_keys"] = state.get("diagnosed_keys", [])[-100:]
    state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def fetch_remote_probe_ts(repo_dir: Path, skip_fetch: bool = False) -> str | None:
    if not skip_fetch:
        r = subprocess.run(
            [GIT_BIN, "-C", str(repo_dir), "fetch", "origin", "main", "--quiet"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if r.returncode != 0:
            print(f"[WARN] git fetch failed: {r.stderr.strip()}", file=sys.stderr)
            return None

    show_ref = "HEAD:data/probe_latest.json" if skip_fetch else "origin/main:data/probe_latest.json"
    r = subprocess.run(
        [GIT_BIN, "-C", str(repo_dir), "show", show_ref],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if r.returncode != 0:
        print(f"[WARN] git show {show_ref} failed: {r.stderr.strip()}", file=sys.stderr)
        return None
    try:
        latest = json.loads(r.stdout)
        return latest.get("probe_timestamp_utc")
    except Exception as e:
        print(f"[WARN] invalid probe_latest.json: {e}", file=sys.stderr)
        return None


def github_get_json(url: str) -> list | dict | None:
    headers = {
        "User-Agent": "EdgeProbe-LocalWatcher/1.0",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        print(f"[WARN] GitHub API HTTP {e.code} for {url}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"[WARN] GitHub API error for {url}: {e}", file=sys.stderr)
        return None


def infer_targets(text: str) -> list[str]:
    low = text.lower()
    targets: list[str] = []
    for t in ("edgeone", "cloudflare", "origin"):
        if t in low:
            targets.append(t)
    if not targets:
        if any(k in low for k in ("过期", "停摆", "stale")):
            targets.append("freshness")
        elif any(k in low for k in ("缺失", "损坏", "不一致", "probe_latest", "probe_snapshots")):
            targets.append("data")
    return targets


def fetch_open_alert_issues(repo_slug: str, label: str = "edge-alert") -> list[dict]:
    url = (
        f"https://api.github.com/repos/{repo_slug}/issues"
        f"?state=open&labels={label}&per_page=10"
    )
    data = github_get_json(url)
    if not isinstance(data, list):
        return []

    results: list[dict] = []
    for issue in data:
        if "pull_request" in issue:
            continue
        number = issue.get("number")
        title = issue.get("title", "")
        html_url = issue.get("html_url", "")
        latest_text = issue.get("body") or ""
        fp_match = re.search(r"edge-alert-fp:([a-f0-9]+)", latest_text)
        fp = fp_match.group(1) if fp_match else "unknown"

        comments_url = issue.get("comments_url")
        if comments_url and (issue.get("comments") or 0) > 0:
            comments = github_get_json(f"{comments_url}?per_page=30")
            if isinstance(comments, list):
                for c in comments:
                    cb = c.get("body") or ""
                    if "edge-alert-fp:" in cb:
                        latest_text = cb
                        cfm = re.search(r"edge-alert-fp:([a-f0-9]+)", cb)
                        if cfm:
                            fp = cfm.group(1)

        targets = infer_targets(latest_text)
        results.append(
            {
                "number": number,
                "title": title,
                "url": html_url,
                "fingerprint": fp,
                "targets": targets,
                "key": f"{number}:{fp}",
            }
        )
    return results


def build_prompt(
    repo_dir: Path,
    repo_slug: str,
    remote_ts: str | None,
    has_new_snapshot: bool,
    open_issues: list[dict],
    new_faults: list[dict],
) -> str:
    issue_summary = (
        "\n".join(
            f"- Issue #{i['number']}: {i['title']} (fingerprint={i['fingerprint']}, targets={','.join(i['targets']) or 'unknown'}, url={i['url']})"
            for i in open_issues
        )
        if open_issues
        else "- 当前无 Open 状态的 `edge-alert` Issue。"
    )
    new_fault_summary = (
        "\n".join(
            f"- Issue #{i['number']} (fingerprint={i['fingerprint']}, targets={','.join(i['targets']) or 'unknown'})"
            for i in new_faults
        )
        if new_faults
        else "- 无新增未排查故障。"
    )

    return f"""你是本地 EdgeProbe 自动化巡检 Agent。请严格遵守 `{repo_dir}/GEMINI.md` 的规则：
- 文件访问仅限定在 `{repo_dir}` 与 `/Users/yxiao/cloudflare`（仅用于 EdgeOne Logpush 脚本）；严禁访问本机其他目录。
- 严禁读取、打印或泄露任何 Secret / Token / Webhook key（包括 `logcontrol.env` 与 `.env` 中的值，以及 `DOMAIN_NAME` 的真实域名）。
- 仓库代码、快照、报告与通知中真实加速域名一律脱敏为 `example.com`；真实域名仅由 `DOMAIN_NAME`（GitHub Secret / 本地 `logcontrol.env`）注入。
- 所有数值必须严格来自真实快照与下载的 EdgeOne 日志，严禁编造。

本次触发状态：
- 最新远端快照时间 (UTC)：`{remote_ts}`（是否新快照：`{has_new_snapshot}`）
- 当前 Open `edge-alert` Issue：
{issue_summary}
- 待排查的新增/变更故障：
{new_fault_summary}

请严格按顺序完成以下 3 个步骤：

### 子任务 1：同步数据并更新对比报告
1. 在 `{repo_dir}` 执行 `git pull --ff-only origin main`。
2. 读取 `data/probe_latest.json` 与 `data/probe_snapshots.jsonl`。
3. 更新 `reports/edge-probe-comparison.md`：
   - 对比 EdgeOne (`demo1.example.com`)、Cloudflare (`demo2.example.com`) 与 Origin (`demo.owasp-juice.shop`) 的响应时间、抽样缓存命中率与对象失败率；
   - 将源站预热与 60 秒等待耗时单独列示，不计入全站指标；
   - 若快照数 `< 24` 或跨度 `< 24h`，显式说明样本量局限；若有 `>= 24` 条则补充 24h 滚动基线；
   - 标注 `Cache-Control: no-cache` 对命中率的影响与字节数等客观特征。

### 子任务 2：EdgeOne 专用故障排查（遵循 `docs/incident-triage-design.md`）
- 若「待排查的新增/变更故障」为空：跳过故障排查，记录「无新增故障告警」。
- 若存在新增/变更故障：
  - **关键规则**：排查只针对 **EdgeOne** 平台；即使告警来源是 Cloudflare，也**不得再次探测 Cloudflare**，只在 EdgeOne 上验证。
  - 对每个待排查故障执行：
    ```bash
    python3 scripts/edgeone_log_triage.py \
      --alert-targets "<targets>" \
      --run-id "issue-<issue_number>-<fingerprint>" \
      --wait-seconds 300
    ```
  - 读取 `.logs_cache/issue-<issue_number>-<fingerprint>/triage_bundle.json`：
    - 若 `status == "skipped_edgeone_healthy"` 或 `skip_non_link_alert`：记录跳过原因，不强开 Logpush。
    - 若执行了 Logpush 并下载了 R2 日志（`r2_logs/*.json`）：结合下载的 EdgeOne 日志、复现响应（含 `eo-log-uuid`）与快照趋势做根因分析，输出到 `reports/incidents/incident-<issue_number>-<fingerprint>.md`（顶部显著标注：**「AI 初诊假设（基于 EdgeOne 日志与快照证据，需人工复核）」**）。
    - **务必核对 `logpush_closed` 字段**：若不是 `true` 且 `logpush_enabled == true`，立即执行 `bash /Users/yxiao/cloudflare/edgeone-control/logcontrol.sh off` 兜底并在企业微信通知中显著告警！
  - 本任务不要自动 `git push` 或修改 GitHub Issue。

### 收尾步骤：发送企业微信处理完成通知
在 `{repo_dir}/.tmp_test/notify.md` 写入简洁的 Markdown 摘要（包含：处理时间、是否新快照与快照总数、子任务 1 结果、子任务 2 结果及 **`logpush_closed` 状态**、报告路径与关键结论；**严禁包含任何密钥或 Webhook URL**），然后运行：
```bash
python3 scripts/edgeone_log_triage.py --notify-wecom --message-file .tmp_test/notify.md
```
发送成功后删除 `.tmp_test/notify.md`。"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic local pre-gate watcher for Edge Probe AGY automation")
    parser.add_argument("--repo-dir", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--repo-slug", default=DEFAULT_REPO_SLUG)
    parser.add_argument("--state-file", default=DEFAULT_STATE_FILE)
    parser.add_argument("--agentapi", default=DEFAULT_AGENTAPI)
    parser.add_argument("--model", default="flash")
    parser.add_argument("--skip-fetch", action="store_true")
    parser.add_argument("--skip-api", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    repo_dir = Path(args.repo_dir).resolve()
    state_path = repo_dir / args.state_file
    state = load_state(state_path)

    remote_ts = fetch_remote_probe_ts(repo_dir, skip_fetch=args.skip_fetch)
    open_issues = [] if args.skip_api else fetch_open_alert_issues(args.repo_slug)

    diagnosed_set = set(state.get("diagnosed_keys", []))
    has_new_snapshot = bool(remote_ts and remote_ts != state.get("last_seen_probe_ts"))
    new_faults = [i for i in open_issues if i["key"] not in diagnosed_set]
    has_new_fault = bool(new_faults)

    if not args.force and not has_new_snapshot and not has_new_fault:
        print(
            f"[SKIP] No new snapshot (ts={remote_ts}) and no new fault (open_issues={len(open_issues)})."
        )
        return 0

    prompt = build_prompt(
        repo_dir=repo_dir,
        repo_slug=args.repo_slug,
        remote_ts=remote_ts,
        has_new_snapshot=has_new_snapshot,
        open_issues=open_issues,
        new_faults=new_faults,
    )

    if args.dry_run:
        print(
            f"[DRY-RUN] WOULD TRIGGER: new_snapshot={has_new_snapshot} (ts={remote_ts}), "
            f"new_fault={has_new_fault} (count={len(new_faults)}), open_issues={len(open_issues)}"
        )
        print("--- PROMPT PREVIEW ---")
        print(prompt)
        return 0

    agentapi_bin = args.agentapi
    if not Path(agentapi_bin).exists():
        print(f"[ERROR] agentapi not found at {agentapi_bin}", file=sys.stderr)
        return 1

    if has_new_fault:
        ids = ",".join(f"#{f['number']}" for f in new_faults[:3])
        conv_title = f"EdgeProbe 报告与 EdgeOne 排查 ({ids})"
    else:
        conv_title = "EdgeProbe 定时报告更新"

    cmd = [
        agentapi_bin,
        "new-conversation",
        f"--model={args.model}",
        f"--title={conv_title}",
        "--",
        prompt,
    ]
    res = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        print(f"[ERROR] agentapi failed (rc={res.returncode}): {res.stderr.strip()}", file=sys.stderr)
        return res.returncode

    if remote_ts:
        state["last_seen_probe_ts"] = remote_ts
    for f in new_faults:
        if f["key"] not in diagnosed_set:
            state.setdefault("diagnosed_keys", []).append(f["key"])
            diagnosed_set.add(f["key"])
    save_state(state_path, state)

    print(
        f"[TRIGGERED] Spawned AGY conversation: new_snapshot={has_new_snapshot} (ts={remote_ts}), "
        f"new_fault={has_new_fault} (count={len(new_faults)})."
    )
    if res.stdout.strip():
        print(res.stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
