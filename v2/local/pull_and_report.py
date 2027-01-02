#!/usr/bin/env python3
"""v2 本地报告入口 —— 下载/UA 切片/facts 已拆到 pull_facts.py（scheduler/triage 复用）。

**本期报告功能暂缓**：默认只拉取 + facts.json，不渲染 report.md、不回评 issue、不写 reported 状态。
render_report / maybe_ai_summary / post_issue_comment 代码保留，仅 --report 显式开启（留给后续阶段）。

用法：
  set -a; source ~/cloudflare/edgeone-control/logcontrol.env; set +a
  python3 v2/local/pull_and_report.py --job-id job-...                 # 等价 pull_facts（默认）
  python3 v2/local/pull_and_report.py --job-id job-... --report        # 后续阶段：渲染 report.md
  python3 v2/local/pull_and_report.py --job-id job-... --report --post-comment
  python3 v2/local/pull_and_report.py --job-id job-... --report --ai-cmd "some-ai-cli -p"
"""

import argparse
import json
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LOCAL_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = LOCAL_DIR.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(LOCAL_DIR))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    r2_client,
)
from pull_facts import build_facts, home_and_image, read_local_json  # noqa: E402,F401

REPO_MARKER = "<!-- edge-probe:v2-report job={job_id} -->"


def cell(obj) -> str:
    if not obj:
        return "-"
    if obj.get("ok"):
        return f"{obj.get('status')} / {obj.get('elapsed_ms')}ms / {obj.get('bytes')}B"
    return f"失败 status={obj.get('status')} err={obj.get('error')}"


def render_report(facts: dict) -> str:
    req = facts.get("request") or {}
    status = facts.get("status") or {}
    out = [
        f"# Edge Probe 报告 · `{facts['job_id']}`",
        "",
        f"- 生成时间 (UTC)：`{facts['generated_at_utc']}`",
        f"- 触发来源：`{req.get('source')}`　创建时间：`{req.get('created_at_utc')}`",
        f"- 选项：`log_triage={bool((req.get('options') or {}).get('log_triage'))}`",
        f"- 当前状态：`{status.get('status')}`　run：{status.get('run_url') or '-'}",
        "",
        "## 1. 探测明细",
        "",
        "| 站点组 | 域名 | provider | 首页 | 图片 | 平均响应(ms) | 命中率 | 对象失败率 |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: |",
    ]
    rows = facts.get("targets") or []
    if not rows:
        out.append("| - | - | - | - | - | - | - | - |")
    for r in rows:
        home, image = r.get("home"), r.get("image")
        out.append(
            f"| `{r['group_id']}` | {r.get('domain_label') or '-'} | `{r['provider']}` | {cell(home)} | {cell(image)} | "
            f"{r.get('avg_response_ms')} | {r.get('sample_hit_ratio')} | {r.get('object_failure_rate')} |"
        )

    out += ["", "## 2. 告警判定（规则集 layer1）", ""]
    sites = facts.get("sites") or []
    if not sites:
        out.append("- 无判定结果（snapshots 为空或探针未产出）。")
    for s in sites:
        out.append(f"### 站点组 `{s['site_key']}` — **{s['status']}**（最高 `{s['highest_severity']}`，指纹 `{s['fingerprint']}`）")
        out.append("")
        out.append(f"- 探测时间 (UTC)：`{s.get('probe_timestamp_utc')}`")
        if s.get("anomalies"):
            for a in s["anomalies"]:
                out.append(f"- **[{a['severity']}] {a['title']}**（`{a['key']}`）：{a['detail']}")
        else:
            out.append("- 未检测到异常。")
        out.append("")

    logs = facts.get("logs")
    if logs is None:
        out += ["## 3. 日志排查", "", "- 本任务未取日志（`options.log_triage=false` 或 triage 未进入 Logpush 段）。", ""]
    else:
        out += [
            "## 3. 日志排查",
            "",
            f"- 捕获状态：`{facts.get('logpush_result') or '-'}`（attempt {logs.get('capture_attempt')}）",
            f"- 时间窗 (UTC)：`{logs.get('window_start_utc')}` → `{logs.get('window_end_utc')}`",
            f"- 候选落地对象：{logs.get('candidate_files')} 个文件 / {logs.get('candidate_records')} 条记录（缺失 {logs.get('missing_files')} 个）",
            f"- UA 归属标记：`{logs.get('ua')}` → 命中 **{logs.get('matched_records')}** 条（{logs.get('matched_files')} 个文件，切片在 `raw/`）",
            "- 局限：落地对象与其它 job 共池（`yyyy/mm/dd/...`），归属仅靠 UA 标记；未命中不等于站点无流量。",
            "",
        ]

    out += ["## 4. 结论要点（确定性）", ""]
    for s in sites:
        keys = ", ".join(f"`{a['key']}`" for a in s.get("anomalies", [])) or "无"
        out.append(f"- 站点组 `{s['site_key']}`：{s['status']}；触发规则：{keys}")
        if logs is not None:
            out.append(f"  - 日志侧：命中 UA 记录 {logs.get('matched_records')} 条（候选 {logs.get('candidate_records')} 条）。")
    if logs is not None and (logs.get("matched_records") or 0) == 0:
        out.append("- 日志未命中 UA 记录：不推断根因，仅陈述探测结果。")
    else:
        out.append("- 日志已命中 UA 记录：可结合 `raw/` 逐条核对状态码与耗时；根因结论仍需人工/AI 复核。")
    out += ["", "## 5. 证据清单（artifacts/" + facts["job_id"] + "/）", ""]
    for f in facts.get("files") or []:
        out.append(f"- `{f}`")
    out += ["", "## 6. 声明", "", "- 规则集为 layer1：未启用基线/趋势规则（无延迟劣化、字节漂移判定）。", "- 本报告由确定性模板生成；如附加 AI 摘要，摘要仅供参考，不构成根因定论。"]
    return "\n".join(out) + "\n"


def maybe_ai_summary(ai_cmd: str, out_dir: Path, role_file: Path, report_text: str) -> None:
    if not role_file.exists():
        print(f"[warn] role file missing: {role_file}")
        return
    prompt = role_file.read_text(encoding="utf-8") + "\n\n---\n以下是本次目录内的事实：\n\n" + report_text
    try:
        proc = subprocess.run(shlex.split(ai_cmd), input=prompt, text=True, capture_output=True, timeout=300, cwd=str(out_dir))
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] ai cmd failed: {exc}")
        return
    text = (proc.stdout or "").strip()
    if proc.returncode != 0 or not text:
        print(f"[warn] ai cmd returned rc={proc.returncode}: {(proc.stderr or '')[:200]}")
        return
    (out_dir / "report.ai.md").write_text(text + "\n", encoding="utf-8")
    with (out_dir / "report.md").open("a", encoding="utf-8") as fh:
        fh.write("\n## 7. AI 分析摘要（模型生成，需人工复核）\n\n" + text + "\n")


def post_issue_comment(job_id: str, facts: dict, report_text: str) -> None:
    token = env("GH_TOKEN") or env("GITHUB_TOKEN") or env("GITHUB_ISSUE_TOKEN") or env("GIT_NEW_TOKEN")
    repo = env("GITHUB_REPOSITORY") or "gcp91020/edge-probe-demo"
    if not token:
        print("[warn] github token missing, skip issue comment")
        return

    def call(method, path, payload=None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"https://api.github.com{path}",
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "edge-probe-local/2.0",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read().decode("utf-8") or "{}"
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            return exc.code, {"message": exc.read().decode("utf-8", errors="replace")[:200]}

    marker = REPO_MARKER.format(job_id=job_id)
    for site in facts.get("sites") or []:
        if site.get("status") != "ALERT":
            continue
        site_key = site["site_key"]
        query = urllib.parse.urlencode({"state": "open", "labels": f"{env('ALERT_LABEL', 'edge-alert')},site:{site_key}", "per_page": 10})
        code, items = call("GET", f"/repos/{repo}/issues?{query}")
        if code != 200 or not isinstance(items, list) or not items:
            print(f"[info] no open issue for site {site_key}, skip comment")
            continue
        issue = items[0]
        code, comments = call("GET", f"/repos/{repo}/issues/{issue['number']}/comments?per_page=100")
        if code == 200 and isinstance(comments, list) and any(marker in (c.get("body") or "") for c in comments):
            print(f"[info] issue #{issue['number']} already has report comment for {job_id}, skip")
            continue
        excerpt = report_text[:18000]
        body = f"### 初诊报告 · `{job_id}`（`{site_key}`）\n\n{excerpt}\n\n{marker}"
        code, res = call("POST", f"/repos/{repo}/issues/{issue['number']}/comments", {"body": body})
        print(f"[ok] comment on issue #{issue['number']}: {code}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Pull job artifacts (+ facts.json). Report rendering disabled this phase unless --report.")
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--out-root", default="artifacts")
    parser.add_argument("--report", action="store_true", help="后续阶段：渲染 report.md（本期默认禁用）")
    parser.add_argument("--ai-cmd", default="")
    parser.add_argument("--post-comment", action="store_true")
    args = parser.parse_args()

    job_id = args.job_id.strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    s3 = r2_client()
    out_dir = Path(args.out_root) / job_id
    facts = build_facts(s3, bucket, job_id, out_dir)

    if not args.report:
        print(f"[ok] artifacts/{job_id}/facts.json (files={len(facts['files'])}, targets={len(facts['targets'])}, logs={'yes' if facts['logs'] else 'no'}); report disabled this phase (--report to enable later)")
        return 0

    report_text = render_report(facts)
    (out_dir / "report.md").write_text(report_text, encoding="utf-8")
    if args.ai_cmd:
        maybe_ai_summary(args.ai_cmd, out_dir, LOCAL_DIR / "roles" / "report.md", report_text)
        report_text = (out_dir / "report.md").read_text(encoding="utf-8")
    if args.post_comment:
        post_issue_comment(job_id, facts, report_text)
    # 本期不再回写 reported 状态（报告功能暂缓，状态机以 triage 终态为准）
    print(f"[ok] artifacts/{job_id}/report.md generated (files={len(facts['files'])}, targets={len(facts['targets'])}, logs={'yes' if facts['logs'] else 'no'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())