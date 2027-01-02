#!/usr/bin/env python3
"""v2 本地 incident_check —— 由 cron/launchd 每 10 分钟调用。

链路：只读同步 GitHub incidents/（git fetch，不动工作树、不产生本地提交）
  → 按 job_id 事务去重（.state/processed_incidents.json）
  → 新故障先标 processing 落盘再排查（防并发重入）
  → 仅按信标里的 targets / r2_prefix 做轻量排查（复测 + R2 证据）
  → 报告 artifacts/<job_id>/report.md → 状态 done / pending_delay / failed。

硬约束：
  - done / processing 的 job_id 直接跳过，严禁重复运行；
  - pending_delay 不死等：本轮记状态即退出，下一轮按需补查；
  - 不修改任何云端开关（Logpush 等），只输出结论与建议动作；
  - 没有新文件时静默退出（exit 0，无输出），不唤醒 AI。

测试（不碰生产）：
  python3 v2/local/incident_check.py --incidents-dir <本地信标目录> \
      --state-dir /tmp/xxx-state --artifacts-dir /tmp/xxx-artifacts

安装（用户操作，见操作清单）：
  */10 * * * * cd /Users/yxiao/edge-probe-demo && set -a && . /Users/yxiao/cloudflare/edgeone-control/logcontrol.env && set +a && /Users/yxiao/.venv/bin/python3 v2/local/incident_check.py >> .logs_cache/incident_check.cron.log 2>&1
"""

import argparse
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path

LOCAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = LOCAL_DIR.parent.parent
sys.path.insert(0, str(REPO_ROOT / "v2" / "scripts"))
from lib.common import DEFAULT_BUCKET, env, get_json, now_iso, r2_client  # noqa: E402

RETEST_TIMEOUT = int(env("INCIDENT_RETEST_TIMEOUT", "8") or "8")
MAX_TARGETS = int(env("INCIDENT_MAX_TARGETS", "10") or "10")
SKIP_STATUSES = ("done", "processing")  # 严禁重复运行


def log(msg: str) -> None:
    print(f"{now_iso()} {msg}", flush=True)


# ---------------------------------------------------------------- 同步（只读）

def git_fetch(repo: Path) -> bool:
    try:
        p = subprocess.run(["git", "-C", str(repo), "fetch", "origin", "main"],
                           capture_output=True, text=True, timeout=60)
        return p.returncode == 0
    except Exception:
        return False


def list_incidents_git(repo: Path) -> list:
    try:
        p = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "--name-only", "origin/main", "incidents/"],
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            return []
        return [l for l in p.stdout.splitlines() if l.endswith(".json")]
    except Exception:
        return []


def read_incident_git(repo: Path, rel: str):
    try:
        p = subprocess.run(["git", "-C", str(repo), "show", f"origin/main:{rel}"],
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            return None
        return json.loads(p.stdout)
    except Exception:
        return None


def list_incidents_dir(root: Path) -> list:
    if not root.exists():
        return []
    return sorted(str(p.relative_to(root)) for p in root.rglob("*.json"))


# ---------------------------------------------------------------- 状态（事务去重）

def load_state(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)  # 原子落盘，防并发重入读到半截状态


# ---------------------------------------------------------------- 轻量排查

def retest(domain: str) -> dict:
    url = f"https://{domain}/"
    try:
        p = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "--max-time", str(RETEST_TIMEOUT),
             "--connect-timeout", "5", "-w", "%{http_code} %{time_total}", url],
            capture_output=True, text=True, timeout=RETEST_TIMEOUT + 5,
        )
        parts = (p.stdout or "").split()
        code = int(parts[0]) if parts and parts[0].isdigit() else 0
        elapsed = float(parts[1]) if len(parts) > 1 else 0.0
        err = (p.stderr or "").strip()[:160] if p.returncode != 0 else None
        return {"url": url, "status": code, "elapsed_s": round(elapsed, 3),
                "ok": p.returncode == 0 and 200 <= code < 400, "error": err}
    except Exception as exc:
        return {"url": url, "status": 0, "elapsed_s": 0.0, "ok": False, "error": str(exc)[:160]}


def r2_evidence(prefix: str) -> dict:
    if not env("CF_ACCESS_KEY"):
        return {"skipped": "no R2 credentials in env"}
    try:
        s3 = r2_client()
        bucket = env("R2_BUCKET", DEFAULT_BUCKET)
        listed = s3.list_objects_v2(Bucket=bucket, Prefix=prefix)
        keys = [i["Key"] for i in listed.get("Contents") or []][:30]
        anomalies = get_json(s3, bucket, prefix + "anomalies.json")
        alert_keys = []
        for site in (anomalies or {}).get("sites") or []:
            alert_keys += [a.get("key") for a in site.get("anomalies") or []]
        logs_present = any(k.startswith(prefix + "raw/") or k.startswith(prefix + "logs/")
                           or k.endswith("logs_manifest.json") for k in keys)
        return {"object_count": len(keys), "keys_sample": keys[:8],
                "anomaly_keys": alert_keys[:12], "logs_present": logs_present}
    except Exception as exc:
        return {"error": str(exc)[:200]}


def investigate(incident: dict, job_id: str, artifacts_dir: Path) -> tuple:
    targets = (incident.get("targets") or [])[:MAX_TARGETS]
    log_status = str(incident.get("log_status") or "none")
    rows, evidences = [], {}
    for t in targets:
        domain = str(t.get("domain") or "")
        rt = retest(domain) if "." in domain else {"url": "-", "status": 0, "elapsed_s": 0,
                                                   "ok": False, "error": "not a hostname (data-level anomaly)"}
        rows.append((t, rt))
        prefix = str(t.get("r2_prefix") or "")
        if prefix and prefix not in evidences:
            evidences[prefix] = r2_evidence(prefix)

    logs_present = any(e.get("logs_present") for e in evidences.values())
    pending = log_status == "pending_delay" and not logs_present
    still_bad = [t for t, rt in rows if not rt["ok"]]
    recovered = [t for t, rt in rows if rt["ok"]]

    lines = [
        f"# 故障排查报告 · {job_id}",
        "",
        f"- 信标检测时间：{incident.get('detected_at_utc')}",
        f"- 本轮检查时间：{now_iso()}",
        f"- log_status：{log_status}" + ("（日志未落地，记 pending_delay，下一轮补查，不等待）" if pending else ""),
        "",
        "## 目标复测",
        "",
        "| 域名 | 信标状态 | 信标原因 | 复测状态 | 耗时(s) | 复测结论 |",
        "|---|---|---|---|---|---|",
    ]
    for t, rt in rows:
        verdict = "正常" if rt["ok"] else f"仍异常 {rt['error'] or rt['status']}"
        lines.append(f"| {t.get('domain')} | {t.get('status')} | {t.get('reason')} | {rt['status']} | {rt['elapsed_s']} | {verdict} |")
    lines += ["", "## R2 证据"]
    for prefix, ev in evidences.items():
        lines.append(f"- `{prefix}`：{json.dumps(ev, ensure_ascii=False)[:400]}")
    lines += ["", "## 结论与建议动作（不自动执行）"]
    if still_bad:
        lines.append(f"- {len(still_bad)} 个目标仍异常：建议人工核查源站/CDN 配置与证书；如需日志定位，请人工开启 Logpush 复现（本脚本不改云端开关）。")
    if recovered:
        lines.append(f"- {len(recovered)} 个目标已恢复：如 GitHub 有对应 open issue，可人工关闭并简注原因（避免泄漏细节）。")
    if pending:
        lines.append("- 日志仍在延迟窗口：本轮不等待；下一轮（10 分钟后）自动补查 R2 是否落地。")
    if not still_bad and not pending:
        lines.append("- 全部目标正常且无待补日志：排查结束。")
    report = "\n".join(lines) + "\n"

    out_dir = artifacts_dir / job_id
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.md").write_text(report, encoding="utf-8")
    return ("pending_delay" if pending else "done"), str(out_dir / "report.md")


# ---------------------------------------------------------------- 主流程

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--incidents-dir", help="本地信标目录（测试用；提供后跳过 git 同步）")
    ap.add_argument("--state-dir", default=str(REPO_ROOT / ".state"))
    ap.add_argument("--artifacts-dir", default=str(REPO_ROOT / "artifacts"))
    ap.add_argument("--repo", default=str(REPO_ROOT))
    args = ap.parse_args()

    state_dir = Path(args.state_dir)
    artifacts_dir = Path(args.artifacts_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / "processed_incidents.json"

    # 单飞锁：上一轮未结束则本轮直接退出
    lock = open(state_dir / "incident_check.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0

    state = load_state(state_path)

    if args.incidents_dir:
        root = Path(args.incidents_dir)
        paths = list_incidents_dir(root)
        read = lambda rel: json.loads((root / rel).read_text(encoding="utf-8"))  # noqa: E731
    else:
        repo = Path(args.repo)
        if not git_fetch(repo):
            log("warn: git fetch failed; scan stale origin/main ref")
        paths = list_incidents_git(repo)
        read = lambda rel: read_incident_git(repo, rel)  # noqa: E731

    handled = 0
    for rel in sorted(paths):
        job_id = Path(rel).stem
        rec = state.get(job_id) or {}
        if rec.get("status") in SKIP_STATUSES:
            continue  # done / processing：严禁重复运行
        incident = read(rel)
        if not isinstance(incident, dict):
            state[job_id] = {**rec, "status": "failed", "last_checked_utc": now_iso(),
                             "error": f"unreadable incident file: {rel}"}
            save_state(state_path, state)
            log(f"{job_id}: unreadable incident file -> failed")
            handled += 1
            continue

        # 先标 processing 落盘，再排查（防并发重入）
        state[job_id] = {**rec, "status": "processing",
                         "first_seen_utc": rec.get("first_seen_utc") or now_iso(),
                         "last_checked_utc": now_iso(), "rounds": int(rec.get("rounds") or 0) + 1,
                         "source": rel}
        save_state(state_path, state)
        try:
            status, report_path = investigate(incident, job_id, artifacts_dir)
            state[job_id] = {**state[job_id], "status": status, "report_path": report_path,
                             "last_checked_utc": now_iso(), "error": None}
        except Exception as exc:
            state[job_id] = {**state[job_id], "status": "failed",
                             "last_checked_utc": now_iso(), "error": str(exc)[:300]}
            log(f"{job_id}: investigate error -> failed: {exc}")
        save_state(state_path, state)
        log(f"{job_id}: {state[job_id]['status']} (round {state[job_id]['rounds']})")
        handled += 1

    # 没有新文件：静默退出，不唤醒 AI
    return 0


if __name__ == "__main__":
    sys.exit(main())