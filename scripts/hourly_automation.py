#!/usr/bin/env python3
"""EdgeProbe hourly watchdog, report generator, and incident automation.

Zero third-party dependencies. All credentials come from logcontrol.env
(outside this repository); nothing sensitive is written to disk or stdout.

Steps per run:
  1. Check GitHub Actions for a run within the last hour; dispatch if missing.
  2. Pull latest snapshots from origin/main and generate a concise HTML report
     with SVG charts and 3-5 data-derived highlights.
  3. Detect new edge-alert Issues; if any, wait 5 minutes, run the EdgeOne
     Logpush triage loop, and send a WeCom completion notification.
  4. On incident: append a brief summary to the hourly report, write a detailed
     incident document (cause / handling / analysis / resolved), and update
     the incident ledger with links to the details.
"""

import argparse
import html
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_DIR = Path("/Users/yxiao/edge-probe-demo")
ENV_FILE = Path("/Users/yxiao/cloudflare/edgeone-control/logcontrol.env")
OUT_DIR = Path("/Users/yxiao/WorkBuddy/2027-01-02-11-57-59/edge-probe-reports")
WORKFLOW = ".github/workflows/edge-probe.yml"
API = "https://api.github.com"
PROVIDERS = ("edgeone", "cloudflare", "origin")
PROVIDER_COLORS = {"edgeone": "#2563eb", "cloudflare": "#ea580c", "origin": "#16a34a"}
SHORT_SENTENCE = "已测试，故障现象消失，判断为源站偶发性故障，建议增强源站的可靠性。"
UA_MARKER = "EdgeProbe-Triage/"


def utc_now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def load_env_file(path=ENV_FILE):
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def resolve_token():
    for key in ("GITHUB_ISSUE_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        v = os.environ.get(key, "").strip()
        if v:
            return v
    raise RuntimeError("Missing GitHub token: set GITHUB_ISSUE_TOKEN in logcontrol.env")


def api(method, path, payload=None, timeout=25):
    token = resolve_token()
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "edge-probe-hourly-automation/1.0",
    }
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            return resp.status, (json.loads(body.decode()) if body else {})
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")[:800]


def run_cmd(cmd, cwd=REPO_DIR, timeout=900, check=True):
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd[:4])}\n"
            f"stdout: {proc.stdout[-1200:]}\nstderr: {proc.stderr[-1200:]}"
        )
    return proc


# ---------------------------------------------------------------------------
# Step 1: watchdog
# ---------------------------------------------------------------------------

def recent_runs(hours=1):
    code, data = api("GET", "/repos/gcp91020/edge-probe-demo/actions/runs?per_page=50")
    if code != 200:
        raise RuntimeError(f"Cannot list Actions runs: HTTP {code} {str(data)[:300]}")
    threshold = utc_now() - timedelta(hours=hours)
    runs = [
        r for r in data.get("workflow_runs", [])
        if parse_iso(r["created_at"]) >= threshold
    ]
    return data.get("total_count", 0), runs


def dispatch_workflow():
    code, data = api(
        "POST",
        f"/repos/gcp91020/edge-probe-demo/actions/workflows/{WORKFLOW}/dispatches",
        {"ref": "main"},
    )
    if code != 204:
        raise RuntimeError(f"workflow_dispatch failed: HTTP {code} {str(data)[:400]}")
    return True


def wait_for_new_run(since_utc, timeout=420, interval=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, data = api("GET", "/repos/gcp91020/edge-probe-demo/actions/runs?per_page=20")
        if code == 200:
            for r in data.get("workflow_runs", []):
                if r["event"] == "workflow_dispatch" and parse_iso(r["created_at"]) >= since_utc:
                    if r["status"] == "completed":
                        return r
        time.sleep(interval)
    return None


def watchdog(hours=1, dry_run=False):
    total, runs = recent_runs(hours)
    if runs:
        return {
            "checked_at": iso(utc_now()),
            "window_hours": hours,
            "runs_in_window": len(runs),
            "dispatched": False,
            "dispatch_run": None,
            "detail": f"最近 {hours} 小时已有 {len(runs)} 次运行，未补触发",
        }
    if dry_run:
        return {
            "checked_at": iso(utc_now()),
            "window_hours": hours,
            "runs_in_window": 0,
            "dispatched": False,
            "dispatch_run": None,
            "detail": "[dry-run] 最近 1 小时无运行，将触发 workflow_dispatch",
        }
    # Give GitHub's delayed scheduler a 5-minute grace window before dispatching
    # (the hourly automation fires at :20, so the decision lands at :25).
    time.sleep(300)
    _, again = recent_runs(hours)
    if again:
        return {
            "checked_at": iso(utc_now()),
            "window_hours": hours,
            "runs_in_window": len(again),
            "dispatched": False,
            "dispatch_run": None,
            "detail": f"首次检查无运行，等待 5 分钟后出现 {len(again)} 次运行，无需补触发",
        }
    trigger_at = utc_now()
    dispatch_workflow()
    new_run = wait_for_new_run(trigger_at)
    return {
        "checked_at": iso(trigger_at),
        "window_hours": hours,
        "runs_in_window": 0,
        "dispatched": True,
        "dispatch_run": (new_run or {}).get("id"),
        "dispatch_conclusion": (new_run or {}).get("conclusion"),
        "detail": (
            f"最近 {hours} 小时无运行（含 5 分钟宽限），已 workflow_dispatch 补触发"
            + (f"，run {(new_run or {}).get('id')} 结论 {(new_run or {}).get('conclusion')}"
               if new_run else "（等待完成超时，已继续拉取数据）")
        ),
    }


# ---------------------------------------------------------------------------
# Step 2: data pull + HTML report
# ---------------------------------------------------------------------------

def fetch_remote_data():
    run_cmd(["git", "fetch", "origin", "main"], timeout=180)
    data_dir = OUT_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    for name in ("probe_snapshots.jsonl", "probe_latest.json"):
        blob = subprocess.check_output(
            ["git", "show", f"origin/main:data/{name}"], cwd=str(REPO_DIR)
        )
        (data_dir / name).write_bytes(blob)
    text = (data_dir / "probe_snapshots.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def load_local_snapshots():
    p = OUT_DIR / "data" / "probe_snapshots.jsonl"
    if not p.exists():
        raise RuntimeError(f"No snapshots at {p}")
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def _chart_svg(snapshots, width=860, height=250):
    """Inline SVG line chart of average response time by provider."""
    pad_l, pad_r, pad_t, pad_b = 52, 20, 28, 44
    plot_w, plot_h = width - pad_l - pad_r, height - pad_t - pad_b
    n = len(snapshots)
    series = {
        p: [float(t.get("avg_response_ms", 0)) for t in
            (next((x for x in s["targets"] if x["provider"] == p), {}) for s in snapshots)]
        for p in PROVIDERS
    }
    all_vals = [v for vals in series.values() for v in vals]
    ymax = max(max(all_vals, default=1000) * 1.15, 100)
    def x(i):
        return pad_l + (plot_w * i / max(n - 1, 1))
    def y(v):
        return pad_t + plot_h - plot_h * (v / ymax)
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
             f'aria-label="三目标平均响应时间变化">']
    parts.append('<rect x="0" y="0" width="100%" height="100%" fill="#ffffff"/>')
    for step in range(5):
        val = ymax * step / 4
        yy = y(val)
        parts.append(f'<line x1="{pad_l}" y1="{yy:.1f}" x2="{width-pad_r}" y2="{yy:.1f}" '
                     'stroke="#e5e7eb" stroke-width="1"/>')
        parts.append(f'<text x="{pad_l-8}" y="{yy+4:.1f}" text-anchor="end" '
                     f'font-size="11" fill="#6b7280">{val:.0f}</text>')
    parts.append(f'<text x="{pad_l}" y="16" font-size="11" fill="#6b7280">ms</text>')
    for p in PROVIDERS:
        pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(series[p]))
        color = PROVIDER_COLORS[p]
        parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.4" '
                     f'stroke-linejoin="round" points="{pts}"/>')
        for i, v in enumerate(series[p]):
            parts.append(f'<circle cx="{x(i):.1f}" cy="{y(v):.1f}" r="3.2" fill="{color}"/>')
    for i, s in enumerate(snapshots):
        label = parse_iso(s["probe_timestamp_utc"]).strftime("%m-%d %H:%M")
        parts.append(f'<text x="{x(i):.1f}" y="{height-16}" text-anchor="middle" '
                     f'font-size="10" fill="#6b7280">{label}</text>')
    lx = pad_l
    for p in PROVIDERS:
        parts.append(f'<rect x="{lx}" y="{height-4}" width="9" height="9" rx="2" '
                     f'fill="{PROVIDER_COLORS[p]}"/>')
        parts.append(f'<text x="{lx+13}" y="{height-4+9}" font-size="11" fill="#374151">{p}</text>')
        lx += 105
    parts.append("</svg>")
    return "".join(parts)


def _status_svg(snapshots, width=860, height=120):
    """Inline SVG showing object failure rate per snapshot and provider."""
    pad_l, pad_r, pad_t, pad_b = 52, 20, 16, 28
    plot_w, plot_h = width - pad_l - pad_r, height - pad_t - pad_b
    n = len(snapshots)
    row_h = plot_h / max(n, 1)
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
             f'aria-label="各轮对象失败率">']
    parts.append('<rect x="0" y="0" width="100%" height="100%" fill="#ffffff"/>')
    for i, s in enumerate(snapshots):
        cy = pad_t + row_h * (i + 0.5)
        label = parse_iso(s["probe_timestamp_utc"]).strftime("%H:%M")
        parts.append(f'<text x="{pad_l-8}" y="{cy+4:.1f}" text-anchor="end" '
                     f'font-size="11" fill="#6b7280">{label}</text>')
        for j, p in enumerate(PROVIDERS):
            t = next((x for x in s["targets"] if x["provider"] == p), {})
            fr = float(t.get("object_failure_rate", 0))
            fill = "#dc2626" if fr >= 0.5 else ("#f59e0b" if fr > 0 else "#22c55e")
            bx = pad_l + 120 + j * 190
            parts.append(f'<rect x="{bx}" y="{cy-7:.1f}" width="150" height="14" rx="3" '
                         'fill="#f3f4f6"/>')
            parts.append(f'<rect x="{bx}" y="{cy-7:.1f}" width="{150*min(fr,1):.1f}" '
                         f'height="14" rx="3" fill="{fill}"/>')
            parts.append(f'<text x="{bx+156}" y="{cy+4:.1f}" font-size="10" '
                         f'fill="#374151">{p} {fr*100:.0f}%</text>')
    parts.append("</svg>")
    return "".join(parts)


def highlights(snapshots):
    """3-5 factual highlights strictly derived from snapshots."""
    out = []
    last = snapshots[-1]
    prev = snapshots[-2] if len(snapshots) >= 2 else None
    ts = parse_iso(last["probe_timestamp_utc"])
    statuses = {
        p: [o["status"] for t in last["targets"] if t["provider"] == p for o in t["objects"]]
        for p in PROVIDERS
    }
    ok = all(all(s == 200 for s in vals) for vals in statuses.values())
    out.append(
        f"**最新一轮可用性**：{ts.strftime('%Y-%m-%d %H:%M UTC')} 探测，"
        + ("三目标对象全部 200，当前正常。" if ok else
           "存在非 200 对象：" + "；".join(
               f"{p}={vals}" for p, vals in statuses.items() if any(s != 200 for s in vals)
           ) + "。")
    )
    avg = {p: next((t["avg_response_ms"] for t in last["targets"] if t["provider"] == p), None)
           for p in PROVIDERS}
    ranked = sorted((v, p) for p, v in avg.items() if v is not None)
    out.append(
        "**耗时排序**：" + " < ".join(f"{p} {v:.0f}ms" for v, p in ranked)
        + (f"；最快与最慢相差 {ranked[-1][0] - ranked[0][0]:.0f}ms。" if len(ranked) >= 2 else "")
    )
    if prev:
        deltas = []
        for p in PROVIDERS:
            cur = next((t["avg_response_ms"] for t in last["targets"] if t["provider"] == p), None)
            old = next((t["avg_response_ms"] for t in prev["targets"] if t["provider"] == p), None)
            if cur is not None and old is not None:
                deltas.append(f"{p} {cur-old:+.0f}ms")
        out.append("**较上一轮变化**：" + "，".join(deltas) + "。")
    hits = {p: next((t.get("sample_hit_ratio") for t in last["targets"] if t["provider"] == p), 0)
            for p in PROVIDERS}
    out.append("**缓存命中样本比**：" + "，".join(f"{p} {hits[p]*100:.0f}%" for p in PROVIDERS)
               + "（仅基于本轮 2 个对象样本，非真实命中率）。")
    warm = last.get("warmup", {}).get("result", {})
    span_h = (ts - parse_iso(snapshots[0]["probe_timestamp_utc"])).total_seconds() / 3600
    out.append(
        f"**样本与冷启动**：累计 {len(snapshots)} 条快照、跨度 {span_h:.1f} 小时"
        + (f"（不足 24h，暂不建趋势基线）" if len(snapshots) < 24 else "")
        + f"；本轮源站预热 {warm.get('status', 'n/a')} / {warm.get('elapsed_ms', 'n/a')}ms，"
        f"隔离等待 {last.get('warmup', {}).get('wait_seconds', 'n/a')}s。"
    )
    return out[:5]


def render_report(snapshots, watchdog_info, incident_summaries):
    now = utc_now()
    highlights_html = "".join(f"<li>{h}</li>" for h in highlights(snapshots))
    if incident_summaries:
        brief_rows = "".join(
            f"<li>{html.escape(s['brief'])} "
            f"<a href='{html.escape(s['detail_rel'])}'>查看详情</a> · "
            f"<a href='incident-ledger.md'>故障台账</a></li>"
            for s in incident_summaries
        )
        brief_html = f"<section><h2>本轮故障简报</h2><ul>{brief_rows}</ul></section>"
    else:
        brief_html = "<section><h2>本轮故障简报</h2><p>无新增 edge-alert 告警，未触发故障排查。</p></section>"
    content = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>EdgeProbe 每小时巡检报告</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;color:#1f2937;
background:#f8fafc;margin:0;padding:24px}}
main{{max-width:920px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;
border-radius:12px;padding:24px 28px}}
h1{{font-size:20px;margin:0 0 6px}} h2{{font-size:15px;margin:22px 0 10px;
border-left:3px solid #2563eb;padding-left:8px}}
.meta{{font-size:12px;color:#6b7280;margin-bottom:14px}}
.chart{{border:1px solid #f1f5f9;border-radius:8px;padding:8px;margin:10px 0}}
ul{{padding-left:20px;line-height:1.7;font-size:13px}}
li{{margin:6px 0}} code{{background:#f3f4f6;padding:1px 4px;border-radius:3px}}
a{{color:#2563eb;text-decoration:none}} a:hover{{text-decoration:underline}}
.badge{{display:inline-block;font-size:11px;padding:2px 8px;border-radius:10px;
background:#dcfce7;color:#166534}}
.badge.warn{{background:#fee2e2;color:#991b1b}}
</style></head><body><main>
<h1>EdgeProbe 每小时巡检报告 <span class="badge {'warn' if watchdog_info.get('dispatched') else ''}">{'已补触发' if watchdog_info.get('dispatched') else '正常运行'}</span></h1>
<div class="meta">生成时间：{iso(now)} ｜ 数据：origin/main 最新 {len(snapshots)} 条快照 ｜ {html.escape(watchdog_info['detail'])}</div>
<h2>三目标平均响应时间变化</h2>
<div class="chart">{_chart_svg(snapshots)}</div>
<h2>各轮对象失败率</h2>
<div class="chart">{_status_svg(snapshots)}</div>
<h2>值得关注的点</h2>
<ul>{highlights_html}</ul>
{brief_html}
<div class="meta" style="margin-top:22px;border-top:1px solid #e5e7eb;padding-top:10px">
内部报告 · 数据均来自真实快照与 GitHub Actions · 不含凭据
</div>
</main></body></html>"""
    reports = OUT_DIR / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    path = reports / f"hourly-{now.strftime('%Y%m%d-%H%M')}.html"
    path.write_text(content, encoding="utf-8")
    (reports / "latest.html").write_text(content, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Step 3 & 4: new alert issue -> wait -> triage -> notice -> ledger
# ---------------------------------------------------------------------------

def load_state():
    p = OUT_DIR / "state.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            pass
    return {"processed_issues": [], "last_issue_check_at": iso(utc_now() - timedelta(hours=1))}


def save_state(state):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    p = OUT_DIR / "state.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(p)


def new_alert_issues(state):
    code, data = api("GET", "/repos/gcp91020/edge-probe-demo/issues?labels=edge-alert&state=open&sort=created&direction=desc&per_page=30")
    if code != 200:
        raise RuntimeError(f"Cannot list issues: HTTP {code} {str(data)[:300]}")
    baseline = parse_iso(state["last_issue_check_at"])
    processed = set(state.get("processed_issues", []))
    found = []
    for item in data:
        num = item["number"]
        if num in processed:
            continue
        if parse_iso(item["created_at"]) >= baseline:
            found.append(item)
    return sorted(found, key=lambda x: x["number"])


def fingerprint_of(issue):
    text = (issue.get("body") or "") + "\n" + "\n".join(
        c.get("body") or "" for c in (issue.get("comments") or [])
    )
    m = re.search(r"edge-alert-fp:([a-f0-9]+)", text)
    return m.group(1) if m else "unknown"


def alert_targets_of(issue):
    """Derive --alert-targets from alert body; default to full set when edgeone is involved."""
    text = issue.get("body") or ""
    found = [p for p in PROVIDERS if p in text]
    return ",".join(found) if found else ",".join(PROVIDERS)


def triage_issue(issue, dry_run=False):
    num = issue["number"]
    fp = fingerprint_of(issue)
    run_id = f"issue-{num}-{fp}"
    alert_targets = alert_targets_of(issue)
    bundle_path = REPO_DIR / ".logs_cache" / run_id / "triage_bundle.json"
    if dry_run:
        return {
            "issue": num, "fingerprint": fp, "detail_rel": f"../incidents/incident-{num}-{fp}.md",
            "brief": f"Issue #{num}（{fp}）[dry-run] 已识别，未执行开关闭环",
            "resolved": None, "logpush_closed": None,
        }
    cmd = [
        sys.executable, "scripts/edgeone_log_triage.py",
        "--alert-targets", alert_targets,
        "--run-id", run_id,
        "--wait-seconds", "300",
        "--warmup-delay", "30",
    ]
    proc = run_cmd(cmd, cwd=REPO_DIR, timeout=900, check=False)
    if not bundle_path.exists():
        raise RuntimeError(f"Triage bundle missing: {bundle_path}\n{proc.stdout[-800:]}\n{proc.stderr[-800:]}")
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    closed = bool(bundle.get("logpush_closed"))
    if bundle.get("logpush_enabled") and not closed:
        run_cmd(["bash", "/Users/yxiao/cloudflare/edgeone-control/logcontrol.sh", "off"], check=False)
        closed = True
        bundle["logpush_closed"] = True
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")

    r2_files = sorted((REPO_DIR / ".logs_cache" / run_id / "r2_logs").glob("*.json"))
    log_stats = {"files": len(r2_files), "records": 0, "statuses": {}, "matched_ua": 0}
    for f in r2_files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        for v in d.get("values", []):
            log_stats["records"] += 1
            st = str(v.get("Status", v.get("status", "n/a")))
            log_stats["statuses"][st] = log_stats["statuses"].get(st, 0) + 1
            ua = str(v.get("RequestUA", ""))
            if UA_MARKER in ua:
                log_stats["matched_ua"] += 1

    repro = bundle.get("edgeone_repro_probes") or bundle.get("reproduction") or []
    statuses = []
    if isinstance(repro, list):
        for item in repro:
            if isinstance(item, dict) and "status" in item:
                statuses.append(item["status"])
    resolved = bool(statuses) and all(int(s) == 200 for s in statuses)
    resolution = ("故障现象消失（复现探测全部 200）" if resolved else
                  "未确认恢复（复现存在非 200 或缺少复现结果）")

    severity = "P1" if "P1" in (issue.get("body") or "") else "P2"
    brief = (f"Issue #{num} [{severity}] 指纹 `{fp}`：{resolution}；"
             f"Logpush {'已关闭' if closed else '未关闭'}，R2 命中 {log_stats['files']} 文件/"
             f"{log_stats['records']} 条日志。")

    detail_rel = f"../incidents/incident-{num}-{fp}.md"
    detail_text = build_incident_detail(
        issue, bundle, log_stats, resolution, resolved, closed, alert_targets, run_id
    )
    inc_dir = OUT_DIR / "incidents"
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / f"incident-{num}-{fp}.md").write_text(detail_text, encoding="utf-8")

    # WeCom completion notification
    notify = (
        "### EdgeProbe 排查完成通知\n"
        f"- 处理时间 (UTC)：{iso(utc_now())}\n"
        f"- 触发原因：Issue #{num}，告警指纹 `{fp}`，{severity}\n"
        f"- 结果：{resolution}\n"
        f"- logpush_closed：{str(closed).lower()}\n"
        f"- R2 日志：{log_stats['files']} 文件 / {log_stats['records']} 条（本次 UA 匹配 {log_stats['matched_ua']} 条）\n"
        f"- 详细报告：{detail_rel}\n"
        f"- 结论：{SHORT_SENTENCE if resolved else '仍需人工复核。'}\n"
    )
    tmp_notify = OUT_DIR / ".tmp_notify.md"
    tmp_notify.write_text(notify, encoding="utf-8")
    try:
        run_cmd([sys.executable, "scripts/edgeone_log_triage.py",
                 "--notify-wecom", "--message-file", str(tmp_notify)], cwd=REPO_DIR, timeout=60)
    finally:
        tmp_notify.unlink(missing_ok=True)

    # Close recovered alert issue with the agreed short sentence
    if resolved and closed:
        api("POST", f"/repos/gcp91020/edge-probe-demo/issues/{num}/comments", {"body": SHORT_SENTENCE})
        api("PATCH", f"/repos/gcp91020/edge-probe-demo/issues/{num}",
            {"state": "closed", "state_reason": "completed"})

    return {
        "issue": num, "fingerprint": fp, "severity": severity,
        "detail_rel": detail_rel, "brief": brief,
        "resolved": resolved, "logpush_closed": closed,
        "checked_at": iso(utc_now()), "run_id": run_id,
    }


def build_incident_detail(issue, bundle, log_stats, resolution, resolved, closed, alert_targets, run_id):
    fp = fingerprint_of(issue)
    body = (issue.get("body") or "").strip()
    repro = bundle.get("edgeone_repro_probes") or bundle.get("reproduction") or []
    repro_lines = "\n".join(
        f"- {i.get('url', 'n/a')} → status={i.get('status')}, "
        f"{i.get('elapsed_ms')}ms, {i.get('bytes')}B, eo_cache={i.get('eo_cache_status')}"
        for i in repro if isinstance(i, dict)
    ) or "- 未记录复现明细，请核对 triage_bundle.json"
    return f"""# 故障详细记录：Issue #{issue['number']} / {fp}

> 自动生成于 {iso(utc_now())}；所有数值来自 GitHub Issue #、triage_bundle.json 与下载的 R2 日志。
> 自动化初诊为**基于事实的假设，需人工复核**；未捕获异常时段日志时不得推断根因。

## 起因
- Issue：[#{issue['number']}]({issue.get('html_url', '')})，标签 `edge-alert`，等级 {'P1' if 'P1' in body else 'P2'}，指纹 `{fp}`。
- 告警正文摘要：

{body[:1200]}

## 处理
- 决策：`--alert-targets {alert_targets}`，run_id `{run_id}`。
- 闭环：`logcontrol.sh on` → 等待 30s → 带唯一 UA 复现 EdgeOne → 轮询下载 R2 → `finally` 强制 `logcontrol.sh off`。
- 开关状态：`logpush_enabled={str(bundle.get('logpush_enabled')).lower()}`，`logpush_closed={str(closed).lower()}`。
- 企微完成通知已发送；{'已按规定留简略评论并关闭 Issue。' if resolved and closed else '未自动关单，需人工复核。'}

## 分析
- R2 日志：{log_stats['files']} 文件 / {log_stats['records']} 条记录，其中本次测试 UA 匹配 {log_stats['matched_ua']} 条；状态码分布 `{json.dumps(log_stats['statuses'], ensure_ascii=False)}`。
- 复现探测：
{repro_lines}
- 证据局限：{'未确认是否捕获到告警时段日志；快照样本有限。' if log_stats['records'] == 0 else '日志为排查期间新产生，可能与告警时段不同，需结合时间窗核对。'}

## 是否解决
- **{resolution}**。
- 简略结论：{SHORT_SENTENCE if resolved else '证据不足，建议人工复核源站与边缘节点日志。'}
"""


def update_ledger(summaries):
    path = OUT_DIR / "incident-ledger.md"
    header = ("# EdgeProbe 历次故障台账\n\n"
              "> 仅内部使用；每行汇总一次告警，可点击「详细记录」关联到起因/处理/分析/是否解决。\n\n"
              "| 时间 (UTC) | Issue | 等级 | 指纹 | 简略汇总 | 是否解决 | Logpush 已关 | 详细记录 |\n"
              "| --- | --- | --- | --- | --- | --- | --- | --- |\n")
    existing = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\|\s*(\d{4}-\d{2}-\d{2}[^|]*)\|\s*#?(\d+)\s*\|", line)
            if m:
                existing[int(m.group(2))] = line
    for s in summaries:
        num = s["issue"]
        target = s.get("ledger_link") or s["detail_rel"].replace("../incidents/", "incidents/", 1)
        link = f"[详细记录]({target})"
        resolved = "是" if s.get("resolved") else ("否" if s.get("resolved") is False else "未核实")
        closed = "是" if s.get("logpush_closed") else "否/未核实"
        row = (f"| {s.get('checked_at', iso(utc_now()))} | #{num} | {s.get('severity', 'n/a')} | "
               f"`{s['fingerprint']}` | {s['brief']} | {resolved} | {closed} | {link} |")
        existing[num] = row
    path.write_text(header + "\n".join(existing[k] for k in sorted(existing)) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="EdgeProbe hourly automation")
    ap.add_argument("--dry-run", action="store_true", help="Do not dispatch, triage, notify, or close issues")
    ap.add_argument("--no-wait", action="store_true", help="Skip the 5-minute wait before triage (testing only)")
    ap.add_argument("--hours", type=int, default=1, help="Watchdog lookback window in hours")
    ap.add_argument("--wait-seconds", type=int, default=300, help="Delay before triage when new alert issue found")
    args = ap.parse_args()

    load_env_file()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    print(f"[START] {iso(utc_now())} dry_run={args.dry_run}")

    wd = watchdog(hours=args.hours, dry_run=args.dry_run)
    print(f"[1] {wd['detail']}")

    snapshots = fetch_remote_data()
    report_path = render_report(snapshots, wd, [])
    print(f"[2] report={report_path} snapshots={len(snapshots)}")

    issues = new_alert_issues(state)
    state["last_issue_check_at"] = iso(utc_now())
    print(f"[3] new edge-alert issues={len(issues)}")
    summaries = []
    if issues:
        if not args.dry_run:
            wait = 0 if args.no_wait else args.wait_seconds
            if wait:
                print(f"[3] waiting {wait}s before triage...")
                time.sleep(wait)
        for issue in issues:
            s = triage_issue(issue, dry_run=args.dry_run)
            summaries.append(s)
            print(f"[3] issue #{s['issue']}: {s['brief']}")
            state.setdefault("processed_issues", []).append(s["issue"])

    if summaries:
        render_report(snapshots, wd, summaries)
        ledger = update_ledger(summaries)
        print(f"[4] ledger={ledger}")

    state["last_run_at"] = iso(utc_now())
    save_state(state)
    print(f"[DONE] {iso(utc_now())}")


if __name__ == "__main__":
    main()
