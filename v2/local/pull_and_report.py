#!/usr/bin/env python3
"""v2 本地出报告 —— 按 job_id 从 R2 拉产物到 artifacts/<job_id>/，按 UA 过滤日志切片，
生成确定性 report.md；可选 AI 摘要（stdin→stdout 的任意 CLI）与回评 GitHub Issue。

用法：
  export CF_ACCESS_KEY=... CF_SECRET_ACCESS_KEY=... CF_S3_API_ENDPOINT=... R2_BUCKET=edgeone-logs
  python3 v2/local/pull_and_report.py --job-id job-20270102-0900-8f3a
  python3 v2/local/pull_and_report.py --job-id ... --post-comment      # 需 GH_TOKEN + GITHUB_REPOSITORY
  python3 v2/local/pull_and_report.py --job-id ... --ai-cmd "some-ai-cli -p"

目录产物：
  artifacts/<job_id>/r2/jobs/<job_id>/*       R2 原样下载
  artifacts/<job_id>/raw/<landing>.jsonl      UA 命中记录
  artifacts/<job_id>/facts.json               机器可读事实
  artifacts/<job_id>/logs_stats.json          日志候选/命中统计
  artifacts/<job_id>/report.md                确定性报告
  artifacts/<job_id>/report.ai.md             可选 AI 摘要
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    get_json,
    get_text,
    now_iso,
    put_json,
    r2_client,
    set_status,
)

REPO_MARKER = "<!-- edge-probe:v2-report job={job_id} -->"


def download_job(s3, bucket: str, job_id: str, out_dir: Path) -> list:
    prefix = f"jobs/{job_id}/"
    files = []
    kwargs = {"Bucket": bucket, "Prefix": prefix}
    while True:
        resp = s3.list_objects_v2(**kwargs)
        for item in resp.get("Contents", []) or []:
            key = item["Key"]
            rel = key[len(prefix):]
            if not rel:
                continue
            target = out_dir / "r2" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            target.write_bytes(body)
            files.append(rel)
        if not resp.get("IsTruncated"):
            break
        kwargs["ContinuationToken"] = resp.get("NextContinuationToken")
    return sorted(files)


def read_local_json(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def read_local_lines(path: Path) -> list:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def collect_logs(s3, bucket: str, job_id: str, out_dir: Path):
    manifest = read_local_json(out_dir / "r2" / "logs_manifest.json")
    if not manifest:
        return None
    ua = manifest.get("ua") or f"EdgeProbe-Job/{job_id}"
    keys = manifest.get("candidate_keys") or []
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    stats = {
        "ua": ua,
        "capture_attempt": manifest.get("capture_attempt"),
        "window_start_utc": manifest.get("window_start_utc"),
        "window_end_utc": manifest.get("window_end_utc"),
        "candidate_files": len(keys),
        "candidate_records": 0,
        "matched_records": 0,
        "matched_files": 0,
        "missing_files": 0,
        "raw_dir": "raw/",
    }
    for key in keys:
        text = get_text(s3, bucket, key)
        if text is None:
            stats["missing_files"] += 1
            continue
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            continue
        values = payload.get("values") if isinstance(payload, dict) else None
        if not isinstance(values, list):
            values = []
        stats["candidate_records"] += len(values)
        matched = [v for v in values if ua in json.dumps(v, ensure_ascii=False)]
        if matched:
            stats["matched_records"] += len(matched)
            stats["matched_files"] += 1
            name = key.rsplit("/", 1)[-1]
            if not name.endswith(".jsonl"):
                name += ".jsonl"
            (raw_dir / name).write_text(
                "\n".join(json.dumps(v, ensure_ascii=False) for v in matched) + "\n", encoding="utf-8"
            )
    (out_dir / "logs_stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    return stats


def home_and_image(line: dict):
    home = None
    image = None
    for obj in line.get("objects") or []:
        if obj.get("path") == "/":
            home = obj
        else:
            image = obj
    return home, image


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
        out += ["## 3. 日志排查", "", "- 本任务未勾选日志排查（`options.log_triage=false`）。", ""]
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
    token = env("GH_TOKEN") or env("GITHUB_TOKEN")
    repo = env("GITHUB_REPOSITORY")
    if not token or not repo:
        print("[warn] GH_TOKEN / GITHUB_REPOSITORY missing, skip issue comment")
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
    parser = argparse.ArgumentParser(description="Pull job artifacts from R2 and build report.md")
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--out-root", default="artifacts")
    parser.add_argument("--ai-cmd", default="")
    parser.add_argument("--post-comment", action="store_true")
    parser.add_argument("--no-update-status", action="store_true")
    args = parser.parse_args()

    job_id = args.job_id.strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    s3 = r2_client()
    out_dir = Path(args.out_root) / job_id
    out_dir.mkdir(parents=True, exist_ok=True)

    files = download_job(s3, bucket, job_id, out_dir)
    if not files:
        raise SystemExit(f"no objects under jobs/{job_id}/ in bucket {bucket}")

    request = read_local_json(out_dir / "r2" / "request.json") or {}
    status = read_local_json(out_dir / "r2" / "status.json") or {}
    anomalies = read_local_json(out_dir / "r2" / "anomalies.json") or {}
    logpush = read_local_json(out_dir / "r2" / "logpush.json") or {}
    snapshots = read_local_lines(out_dir / "r2" / "snapshots.jsonl")

    targets = []
    for ln in snapshots:
        home, image = home_and_image(ln)
        targets.append(
            {
                "group_id": ln.get("group_id"),
                "domain_label": ln.get("domain_label") or "",
                "provider": ln.get("provider"),
                "base_url": ln.get("base_url"),
                "avg_response_ms": ln.get("avg_response_ms"),
                "sample_hit_ratio": ln.get("sample_hit_ratio"),
                "object_failure_rate": ln.get("object_failure_rate"),
                "home": home,
                "image": image,
            }
        )

    logs = collect_logs(s3, bucket, job_id, out_dir) if logpush else None

    facts = {
        "job_id": job_id,
        "generated_at_utc": now_iso(),
        "files": files,
        "request": request,
        "status": status,
        "sites": anomalies.get("sites") or [],
        "logpush_result": logpush.get("result"),
        "targets": targets,
        "logs": logs,
    }
    (out_dir / "facts.json").write_text(json.dumps(facts, ensure_ascii=False, indent=2), encoding="utf-8")

    report_text = render_report(facts)
    (out_dir / "report.md").write_text(report_text, encoding="utf-8")

    if args.ai_cmd:
        maybe_ai_summary(args.ai_cmd, out_dir, Path(__file__).resolve().parent / "roles" / "report.md", report_text)
        report_text = (out_dir / "report.md").read_text(encoding="utf-8")

    if args.post_comment:
        post_issue_comment(job_id, facts, report_text)

    if not args.no_update_status:
        try:
            set_status(s3, bucket, job_id, status="reported", reported_at_utc=now_iso())
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] update status failed: {exc}")

    print(f"[ok] artifacts/{job_id}/report.md generated (files={len(files)}, targets={len(targets)}, logs={'yes' if logs else 'no'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
