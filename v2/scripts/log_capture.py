#!/usr/bin/env python3
"""v2 log_capture —— 单飞抓日志：开 Logpush → 复现探测 → 等日志落地 → 关 Logpush。

仅在 jobs/<job_id>/request.json 的 options.log_triage == true 时执行。
并发约束：workflow 中本 job 使用 job 级 concurrency（group: eo-logpush-capture，cancel-in-progress: false）
          —— Logpush 是全局单例开关，同一时刻只能有一个 job 处于本阶段。

状态流转（写 jobs/<job_id>/status.json）：
  probed → log_capturing → logs_captured
                         → pending_delay（attempt+1，等待 cron 重派，最多 MAX_CAPTURE_ATTEMPTS 次）
                         → logs_unavailable（attempt 用尽）
                         → failed:logpush_on（开开关失败）
                         → failed:logpush_off（关开关重试耗尽，需人工在控制台确认；exit 1）

输出：
  jobs/<job_id>/logpush.json      {attempt, on_at_utc, off_at_utc, closed, result, reproduce, error}
  jobs/<job_id>/logs_manifest.json {ua, window_start_utc, window_end_utc, capture_attempt, candidate_keys, candidate_count}

重要局限：落地位与其它 job 共池（yyyy/mm/dd/...），"有候选对象"只说明窗口内有日志写入，
真正的归属由本地 pull_and_report.py 按 UA 标记（EdgeProbe-Job/<job_id>）过滤。
"""

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    get_json,
    get_text,
    mask_host,
    now_iso,
    parse_utc,
    put_json,
    r2_client,
    set_status,
)
from probe import probe_url  # noqa: E402

LOGCONTROL = Path(__file__).resolve().parent / "lib" / "logcontrol.sh"
TERMINAL_RESULTS = ("logs_captured", "logs_unavailable")


def logcontrol(action: str, timeout: float) -> tuple:
    try:
        proc = subprocess.run(
            ["bash", str(LOGCONTROL), action],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=os_environ(),
        )
    except subprocess.TimeoutExpired:
        return False, f"timeout after {timeout}s"
    out = ((proc.stdout or "") + (proc.stderr or "")).strip()[-800:]
    return proc.returncode == 0, out


def os_environ():
    import os

    return os.environ.copy()


def parse_landing_ts(key: str):
    base = key.rsplit("/", 1)[-1]
    if len(base) < 19:
        return None
    try:
        return datetime.strptime(base[:19], "%Y-%m-%dT%H-%M-%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def list_landing_keys(s3, bucket: str, start: datetime, end: datetime) -> list:
    keys = []
    day = start.date()
    last = end.date()
    while day <= last:
        prefix = f"{day.strftime('%Y')}/{day.strftime('%m')}/{day.strftime('%d')}/"
        kwargs = {"Bucket": bucket, "Prefix": prefix}
        while True:
            resp = s3.list_objects_v2(**kwargs)
            for item in resp.get("Contents", []) or []:
                key = item["Key"]
                ts = parse_landing_ts(key)
                if ts is None or (start - timedelta(seconds=5) <= ts <= end + timedelta(seconds=5)):
                    keys.append(key)
            if not resp.get("IsTruncated"):
                break
            kwargs["ContinuationToken"] = resp.get("NextContinuationToken")
        day += timedelta(days=1)
    return sorted(set(keys))


def reproduction_probe(request: dict, job_id: str, waves: int, wave_gap: int, timeout: float) -> list:
    ua = f"EdgeProbe-Job/{job_id}"
    hosts = []
    for group in request.get("groups") or []:
        image = str(group.get("image") or "").strip()
        paths = ["/"] + ([image] if image and image != "/" else [])
        for domain in group.get("domains") or []:
            label = str(domain.get("label") or "").strip()
            if domain.get("edgeone_host"):
                hosts.append({"group_id": group.get("group_id"), "label": label or domain["edgeone_host"], "provider": "edgeone", "base": f"https://{domain['edgeone_host']}", "paths": paths})
            if domain.get("cloudflare_host"):
                hosts.append({"group_id": group.get("group_id"), "label": label or domain["cloudflare_host"], "provider": "cloudflare", "base": f"https://{domain['cloudflare_host']}", "paths": paths})
            if domain.get("host"):
                hosts.append({"group_id": group.get("group_id"), "label": label or domain["host"], "provider": "site", "base": f"https://{domain['host']}", "paths": paths})

    summary = [{"provider": h["provider"], "label": h["label"], "base_url": mask_host(h["base"]), "requests": 0, "ok": 0, "statuses": []} for h in hosts]
    for wave in range(max(1, waves)):
        for idx, host in enumerate(hosts):
            for path in host["paths"]:
                res = probe_url(host["base"].rstrip("/") + path, timeout, ua, path)
                entry = summary[idx]
                entry["requests"] += 1
                if res["ok"]:
                    entry["ok"] += 1
                entry["statuses"].append(res["status"])
        if wave < waves - 1 and wave_gap > 0:
            time.sleep(wave_gap)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="v2 log_capture: single-flight EdgeOne log capture for a job")
    parser.add_argument("--job-id", default=env("JOB_ID"))
    args = parser.parse_args()

    job_id = (args.job_id or "").strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    wait_seconds = int(env("CAPTURE_WAIT_SECONDS", "300") or "300")
    poll_seconds = int(env("CAPTURE_POLL_SECONDS", "15") or "15")
    settle_seconds = int(env("CAPTURE_SETTLE_SECONDS", "20") or "20")
    waves = int(env("REPRO_WAVES", "2") or "2")
    wave_gap = int(env("REPRO_WAVE_GAP_SECONDS", "60") or "60")
    probe_timeout = float(env("REPRO_REQUEST_TIMEOUT", "10") or "10")
    lc_timeout = float(env("LOGCONTROL_TIMEOUT", "45") or "45")
    max_attempts = int(env("MAX_CAPTURE_ATTEMPTS", "3") or "3")
    s3 = r2_client()

    request = get_json(s3, bucket, f"jobs/{job_id}/request.json")
    if request is None:
        raise SystemExit(f"request.json not found: jobs/{job_id}/request.json")
    if not (request.get("options") or {}).get("log_triage"):
        print(f"[skip] job {job_id}: options.log_triage is false")
        return 0

    status = get_json(s3, bucket, f"jobs/{job_id}/status.json") or {}
    cur = str(status.get("status") or "")
    if cur not in ("probed", "log_capturing", "pending_delay"):
        print(f"[skip] job {job_id}: status={cur!r} not ready for log capture")
        return 0

    prev = get_json(s3, bucket, f"jobs/{job_id}/logpush.json") or {}
    if prev.get("result") in TERMINAL_RESULTS:
        print(f"[skip] job {job_id}: logpush already terminal ({prev.get('result')})")
        return 0

    attempt = int(prev.get("attempt") or 0) + 1
    record = {"job_id": job_id, "attempt": attempt, "on_at_utc": None, "off_at_utc": None, "closed": None, "result": None, "error": None, "reproduce": [], "ua": f"EdgeProbe-Job/{job_id}"}

    set_status(s3, bucket, job_id, status="log_capturing", log_triage_attempt=attempt)

    # 1) 开 Logpush
    ok, out = logcontrol("on", lc_timeout)
    if not ok:
        record.update({"result": "on_failed", "error": out or "logcontrol on failed", "closed": False})
        put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
        set_status(s3, bucket, job_id, status="failed:logpush_on", last_error=f"logcontrol on failed: {out[:200]}")
        print(f"[fail] job {job_id}: logcontrol on failed: {out[:200]}")
        return 0
    on_at = datetime.now(timezone.utc)
    record["on_at_utc"] = now_iso(on_at)

    # 2) 复现探测（UA 带 job_id）
    try:
        record["reproduce"] = reproduction_probe(request, job_id, waves, wave_gap, probe_timeout)
    except Exception as exc:  # noqa: BLE001 - 复现探测失败不阻断关开关
        record["error"] = f"reproduce probe error: {exc}"

    # 3) 等日志落地
    deadline = time.monotonic() + wait_seconds
    found = []
    while True:
        found = list_landing_keys(s3, bucket, on_at, datetime.now(timezone.utc))
        if found:
            time.sleep(max(0, settle_seconds))
            found = list_landing_keys(s3, bucket, on_at, datetime.now(timezone.utc))
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(max(1, min(poll_seconds, max(1, int(deadline - time.monotonic())))))

    # 4) 关 Logpush（重试 0/3/10/30s）
    closed = False
    last_out = ""
    for delay in (0, 3, 10, 30):
        if delay:
            time.sleep(delay)
        ok, last_out = logcontrol("off", lc_timeout)
        if ok:
            closed = True
            break
    off_at = datetime.now(timezone.utc)
    record["off_at_utc"] = now_iso(off_at)
    record["closed"] = closed
    if not closed:
        record.update({"result": "off_failed", "error": (last_out or "logcontrol off failed")[:500]})
        put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
        put_json(
            s3,
            bucket,
            f"jobs/{job_id}/logs_manifest.json",
            {"job_id": job_id, "ua": record["ua"], "window_start_utc": now_iso(on_at), "window_end_utc": now_iso(off_at), "capture_attempt": attempt, "candidate_keys": found, "candidate_count": len(found)},
        )
        set_status(s3, bucket, job_id, status="failed:logpush_off", last_error="logcontrol off failed after retries; 需人工在 EdgeOne 控制台确认关闭")
        print(f"[fail] job {job_id}: logcontrol off failed after retries: {last_out[:200]}")
        return 1

    # 5) 终态判定
    if found:
        record["result"] = "logs_captured"
        new_status = "logs_captured"
    elif attempt >= max_attempts:
        record["result"] = "logs_unavailable"
        new_status = "logs_unavailable"
    else:
        record["result"] = "pending_delay"
        new_status = "pending_delay"

    put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
    put_json(
        s3,
        bucket,
        f"jobs/{job_id}/logs_manifest.json",
        {
            "job_id": job_id,
            "ua": record["ua"],
            "window_start_utc": now_iso(on_at),
            "window_end_utc": now_iso(off_at),
            "capture_attempt": attempt,
            "candidate_keys": found,
            "candidate_count": len(found),
            "note": "候选=窗口内落地对象；归属由本地按 UA 过滤",
        },
    )
    set_status(s3, bucket, job_id, status=new_status, log_triage_attempt=attempt)
    print(f"[ok] job {job_id}: attempt={attempt} result={record['result']} candidates={len(found)} closed={closed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
