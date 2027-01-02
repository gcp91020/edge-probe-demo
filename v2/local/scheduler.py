#!/usr/bin/env python3
"""v2 本地 scheduler —— 由系统 cron/launchd 每分钟调用（WorkBuddy 自动化不支持分钟级 RRULE）。

到点判定（任务说明 §7.2）：
  status == "probed" 且 now >= trigger_at_utc + 2min 且 triage.json 无终态 → 拉取 + triage
  status == "pending_delay"（Logpush 等待重试）且 updated_at + 60s 已到 → 再试
  status == "triaging" 且 updated_at 超 10min（上轮 triage 崩溃/休眠）→ 重试

并发控制：.locks/scheduler.lock 非阻塞单飞——上一轮未结束则本轮直接退出（不叠加）。
Logpush 全局单例由 triage 内部的 eo-logpush.lock 保证，锁竞争只跳过该 job 的 Logpush 段。
单轮处理上限 MAX_JOBS_PER_ROUND(5)；日志 append 到 .logs_cache/scheduler.log（已忽略不入库）。

安装（用户操作，见操作清单）：
  * * * * * cd /Users/yxiao/edge-probe-demo && set -a && . /Users/yxiao/cloudflare/edgeone-control/logcontrol.env && set +a && /Users/yxiao/.venv/bin/python3 v2/local/scheduler.py >> .logs_cache/scheduler.cron.log 2>&1

手动：
  python3 v2/local/scheduler.py --dry-run          # 只列到点 job
  python3 v2/local/scheduler.py --job-id job-...   # 强制处理单个 job（不受到点限制）
"""

import argparse
import fcntl
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOCAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = LOCAL_DIR.parent.parent
SCRIPTS_DIR = REPO_ROOT / "v2" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(LOCAL_DIR))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    TRIAGE_TERMINAL,
    env,
    get_json,
    now_iso,
    parse_utc,
    r2_client,
)
from pull_facts import build_facts  # noqa: E402
import triage as triage_mod  # noqa: E402

LOCK_DIR = REPO_ROOT / ".locks"
LOG_DIR = REPO_ROOT / ".logs_cache"
DUE_DELAY_SECONDS = int(env("TRIAGE_DUE_DELAY_SECONDS", "120") or "120")
PENDING_RETRY_SECONDS = int(env("TRIAGE_PENDING_RETRY_SECONDS", "60") or "60")
TRIAGING_STALE_SECONDS = int(env("TRIAGE_STALE_SECONDS", "600") or "600")
MAX_JOBS_PER_ROUND = int(env("MAX_JOBS_PER_ROUND", "5") or "5")
SCAN_LIMIT = int(env("SCHEDULER_SCAN_LIMIT", "300") or "300")
PULL_FAIL_ALERT_THRESHOLD = 5


def log(msg: str) -> None:
    line = f"{now_iso()} {msg}"
    print(line, flush=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with (LOG_DIR / "scheduler.log").open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def send_wecom(content: str) -> bool:
    webhook = env("WECOM_WEBHOOK_URL") or env("WE_COM_ROBOT")
    if not webhook:
        return False
    payload = {"msgtype": "markdown", "markdown": {"content": content}}
    req = urllib.request.Request(webhook, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8")).get("errcode") == 0
    except Exception:  # noqa: BLE001
        return False


def list_status_keys(s3, bucket: str) -> list:
    keys = []
    kwargs = {"Bucket": bucket, "Prefix": "jobs/"}
    while True:
        resp = s3.list_objects_v2(**kwargs)
        for item in resp.get("Contents", []) or []:
            if item["Key"].endswith("/status.json"):
                keys.append(item["Key"])
        if not resp.get("IsTruncated"):
            break
        kwargs["ContinuationToken"] = resp.get("NextContinuationToken")
    return sorted(keys, reverse=True)[:SCAN_LIMIT]


def due_jobs(s3, bucket: str, now: datetime) -> list:
    """返回 [(job_id, status_doc, reason)]；triage 已终态的跳过。"""
    out = []
    for key in list_status_keys(s3, bucket):
        job_id = key.split("/")[1]
        if not JOB_ID_RE.match(job_id):
            continue
        st = get_json(s3, bucket, key)
        if not st:
            continue
        status = str(st.get("status") or "")
        updated = parse_utc(st.get("updated_at_utc")) or parse_utc(st.get("created_at_utc"))
        reason = None
        if status == "probed":
            trigger = parse_utc(st.get("trigger_at_utc")) or parse_utc(st.get("created_at_utc"))
            if trigger and now >= trigger + timedelta(seconds=DUE_DELAY_SECONDS):
                reason = "probed+2min"
        elif status == "pending_delay":
            if updated and now >= updated + timedelta(seconds=PENDING_RETRY_SECONDS):
                reason = "pending_delay-retry"
        elif status == "triaging":
            if updated and now >= updated + timedelta(seconds=TRIAGING_STALE_SECONDS):
                reason = "triaging-stale-retry"
        if not reason:
            continue
        tri = get_json(s3, bucket, f"jobs/{job_id}/triage.json")
        if tri and tri.get("result") in TRIAGE_TERMINAL:
            continue
        out.append((job_id, st, reason))
    return out


def process_job(s3, bucket: str, job_id: str, out_root: Path) -> str:
    out_dir = out_root / job_id
    fail_file = LOCK_DIR / f"pull-fail-{job_id}.json"
    try:
        build_facts(s3, bucket, job_id, out_dir)
        if fail_file.exists():
            fail_file.unlink()
    except Exception as exc:  # noqa: BLE001 - R2 不可达：本轮跳过，下轮重试
        n = 1
        if fail_file.exists():
            try:
                n = int(json.loads(fail_file.read_text()).get("count", 0)) + 1
            except Exception:  # noqa: BLE001
                pass
        LOCK_DIR.mkdir(parents=True, exist_ok=True)
        fail_file.write_text(json.dumps({"count": n, "last_error": str(exc)[:200], "at": now_iso()}))
        log(f"[warn] {job_id} pull failed ({n}): {str(exc)[:160]}")
        if n == PULL_FAIL_ALERT_THRESHOLD:
            send_wecom(f"### EdgeProbe 本地拉取连续失败\n- job：`{job_id}`\n- 连续 {n} 轮 R2 拉取失败，请检查本机网络/凭据。\n- 最后错误：{str(exc)[:120]}")
        return "pull_failed"
    return triage_mod.run_job(s3, bucket, job_id, out_dir, skip_pull=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Per-minute local scheduler: pull due jobs + triage")
    parser.add_argument("--job-id", default="", help="强制处理单个 job（不受到点限制）")
    parser.add_argument("--out-root", default="artifacts")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    LOCK_DIR.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(str(LOCK_DIR / "scheduler.lock"), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        print("[skip] previous scheduler round still running")
        return 0

    started = time.monotonic()
    try:
        bucket = env("R2_BUCKET", DEFAULT_BUCKET)
        s3 = r2_client()
        out_root = Path(args.out_root)
        now = datetime.now(timezone.utc)

        if args.job_id:
            job_id = args.job_id.strip()
            if not JOB_ID_RE.match(job_id):
                raise SystemExit(f"invalid job_id: {job_id!r}")
            todo = [(job_id, {}, "manual")]
        else:
            todo = due_jobs(s3, bucket, now)

        if args.dry_run:
            for job_id, st, reason in todo:
                log(f"[due] {job_id} status={st.get('status')} reason={reason}")
            log(f"[dry-run] due={len(todo)}")
            return 0

        if not todo:
            return 0
        log(f"[round] due={len(todo)} processing<={MAX_JOBS_PER_ROUND}")
        for job_id, st, reason in todo[:MAX_JOBS_PER_ROUND]:
            log(f"[job] {job_id} reason={reason}")
            try:
                result = process_job(s3, bucket, job_id, out_root)
                log(f"[job] {job_id} -> {result}")
            except Exception as exc:  # noqa: BLE001 - 单 job 失败不阻断其它 job
                log(f"[warn] {job_id} triage error: {str(exc)[:200]}")
        log(f"[round] done in {time.monotonic() - started:.1f}s")
        return 0
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())