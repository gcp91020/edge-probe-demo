#!/usr/bin/env python3
"""v2 本地 triage —— 排查决策树（任务说明 §7.2）：

  门控（open issue + 报告方∈{cloudflare,origin} + 含 EO 域名）
    → EO/故障目标复测（3 attempt）
      → 原故障目标恢复：关 issue + 脱敏简评（recovered）
      → EO 正常：eo_normal + 简评（故障在 CF/源站侧，不碰 Logpush）
      → EO 也失败：Logpush 段（开→UA 复现→等 300s→关→UA 切片）
  终态写 jobs/<job_id>/triage.json + status.json；终态即跳过（幂等）。

Logpush 段开关：LOGPUSH_ENABLED（默认 false → 短路终态 logpush_skipped；
WP-4 投递延迟实测通过后置 true 接回，等待窗口 CAPTURE_WAIT_SECONDS 按实测校准）。
单飞锁：.locks/eo-logpush.lock（fcntl.flock LOCK_EX|LOCK_NB，macOS/Linux 通用；
锁竞争本轮跳过，不阻塞其它 job 的拉取/判定）。锁内再查 EO 任务实时状态，已被他人开启则先关再开。

用法：
  set -a; source ~/cloudflare/edgeone-control/logcontrol.env; set +a
  python3 v2/local/triage.py --job-id job-...                 # 独立：自动拉取 + 决策
  python3 v2/local/triage.py --job-id job-... --skip-pull     # scheduler 已拉取时
  --ai-cmd 为预留钩子，本期不接 AI 分析。

issue 简评一律脱敏（不出现完整主机名/日志原文），marker 去重：
  event=triage / event=local-recovery / event=logpush-on-failed / event=logpush-off-failed
"""

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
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
    mask_host,
    now_iso,
    parse_utc,
    put_json,
    r2_client,
    set_status,
)
import probe as probe_mod  # noqa: E402
from pull_facts import build_facts, collect_logs, read_local_json, read_local_lines  # noqa: E402

LOGCONTROL = SCRIPTS_DIR / "lib" / "logcontrol.sh"
LOCK_DIR = REPO_ROOT / ".locks"
API = "https://api.github.com"
WAIT_SECONDS = int(env("CAPTURE_WAIT_SECONDS", "300") or "300")
POLL_SECONDS = int(env("CAPTURE_POLL_SECONDS", "15") or "15")
SETTLE_SECONDS = int(env("CAPTURE_SETTLE_SECONDS", "20") or "20")
REPRO_WAVES = int(env("REPRO_WAVES", "2") or "2")
REPRO_WAVE_GAP = int(env("REPRO_WAVE_GAP_SECONDS", "60") or "60")
MAX_CAPTURE_ATTEMPTS = int(env("MAX_CAPTURE_ATTEMPTS", "3") or "3")
LC_TIMEOUT = float(env("LOGCONTROL_TIMEOUT", "45") or "45")
LOGPUSH_ENABLED = env("LOGPUSH_ENABLED", "false").lower() == "true"
RETEST_ATTEMPTS = int(env("RETEST_ATTEMPTS", "3") or "3")
RETEST_BACKOFF = [int(x) for x in (env("PROBE_RETRY_BACKOFF", "0,5,15") or "0,5,15").split(",")]


# ----------------------------------------------------------------------------- GitHub（issue 简评/关闭）

def gh_token() -> str:
    return env("GH_TOKEN") or env("GITHUB_TOKEN") or env("GITHUB_ISSUE_TOKEN") or env("GIT_NEW_TOKEN")


def gh_repo() -> str:
    return env("GITHUB_REPOSITORY") or "gcp91020/edge-probe-demo"


def gh_request(method: str, path: str, payload=None, timeout: float = 25.0):
    token = gh_token()
    if not token:
        return 0, {"message": "no github token in env"}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"{API}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "edge-probe-triage/2.0",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8") or "{}"
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        return exc.code, {"message": exc.read().decode("utf-8", errors="replace")[:200]}
    except Exception as exc:  # noqa: BLE001
        return 0, {"message": str(exc)[:200]}


def open_issue_for(site_key: str):
    """返回 (issue|None, api_ok)。API 失败时 api_ok=False → 门控 triage_deferred（fail-safe 不漏排查）。"""
    query = urllib.parse.urlencode({"state": "open", "labels": f"{env('ALERT_LABEL', 'edge-alert')},site:{site_key}", "per_page": 10})
    code, items = gh_request("GET", f"/repos/{gh_repo()}/issues?{query}")
    if code != 200 or not isinstance(items, list):
        return None, False
    issues = [it for it in items if "pull_request" not in it]
    return (issues[0] if issues else None), True


def issue_comments(number: int) -> list:
    code, items = gh_request("GET", f"/repos/{gh_repo()}/issues/{number}/comments?per_page=100")
    return items if code == 200 and isinstance(items, list) else []


def comment_once(number: int, job_id: str, site_key: str, event: str, text: str) -> bool:
    marker = f"<!-- edge-probe:v2 job={job_id} site={site_key} event={event} -->"
    if any(marker in (c.get("body") or "") for c in issue_comments(number)):
        return True  # 已评过，幂等跳过
    code, _ = gh_request("POST", f"/repos/{gh_repo()}/issues/{number}/comments", {"body": text + "\n\n" + marker})
    return code in (200, 201)


def close_issue(number: int) -> bool:
    code, _ = gh_request("PATCH", f"/repos/{gh_repo()}/issues/{number}", {"state": "closed"})
    return code in (200, 201)


# ----------------------------------------------------------------------------- Logpush 控制（迁自 log_capture.py）

def logcontrol(action: str, timeout: float) -> tuple:
    try:
        proc = subprocess.run(["bash", str(LOGCONTROL), action], capture_output=True, text=True, timeout=timeout, env=os.environ.copy())
    except subprocess.TimeoutExpired:
        return False, f"timeout after {timeout}s"
    out = ((proc.stdout or "") + (proc.stderr or "")).strip()[-800:]
    return proc.returncode == 0, out


def tc3_call(action: str, payload: dict, timeout: float = 20.0):
    """腾讯云 TC3-HMAC-SHA256 签名调用（只读 Describe 用）。密钥全走环境变量。"""
    secret_id = env("TENCENTCLOUD_SECRET_ID")
    secret_key = env("TENCENTCLOUD_SECRET_KEY")
    if not secret_id or not secret_key:
        return None
    host, service = "teo.tencentcloudapi.com", "teo"
    version = env("EO_API_VERSION", "2022-09-01")
    region = env("EO_REGION", "ap-guangzhou")
    body = json.dumps(payload, separators=(",", ":"))
    now = datetime.now(timezone.utc)
    timestamp = int(now.timestamp())
    date_str = now.strftime("%Y-%m-%d")
    ct = "application/json; charset=utf-8"
    canonical_headers = f"content-type:{ct}\nhost:{host}\nx-tc-action:{action.lower()}\n"
    signed_headers = "content-type;host;x-tc-action"
    canonical_request = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashlib.sha256(body.encode()).hexdigest()}"
    cred_scope = f"{date_str}/{service}/tc3_request"
    string_to_sign = f"TC3-HMAC-SHA256\n{timestamp}\n{cred_scope}\n{hashlib.sha256(canonical_request.encode()).hexdigest()}"

    def hs(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    signing = hs(hs(hs(("TC3" + secret_key).encode(), date_str), service), "tc3_request")
    signature = hmac.new(signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        f"https://{host}/",
        data=body.encode(),
        method="POST",
        headers={
            "Authorization": f"TC3-HMAC-SHA256 Credential={secret_id}/{cred_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            "Content-Type": ct,
            "Host": host,
            "X-TC-Action": action,
            "X-TC-Timestamp": str(timestamp),
            "X-TC-Version": version,
            "X-TC-Region": region,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8")).get("Response")
    except Exception:  # noqa: BLE001
        return None


def eo_task_status():
    """查 EO 推送任务实时 DeliveryStatus（enabled/disabled），失败返回 None。"""
    resp = tc3_call("DescribeRealtimeLogDeliveryTasks", {"ZoneId": env("EO_ZONE_ID")})
    if not resp:
        return None
    for task in resp.get("RealtimeLogDeliveryTasks") or []:
        if str(task.get("TaskId")) == env("EO_TASK_ID"):
            return task.get("DeliveryStatus")
    return None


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
    day, last = start.date(), end.date()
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


# ----------------------------------------------------------------------------- 复测 / 复现

def group_paths(group: dict) -> list:
    image = str(group.get("image") or "").strip()
    paths = ["/"]
    if image and image != "/":
        paths.append(image if image.startswith("/") else "/" + image)
    return paths


def retest_target(base_url: str, paths: list, ua: str) -> dict:
    results = [probe_mod.probe_path(base_url, p, ua, RETEST_ATTEMPTS, RETEST_BACKOFF) for p in paths]
    return {
        "base_url": base_url,
        "paths": paths,
        "final_ok": all(r["final_ok"] for r in results),
        "per_path": [{"path": r["path"], "final_ok": r["final_ok"], "recovered_on_retry": r["recovered_on_retry"],
                      "last_status": r["attempts"][-1]["http_code"], "last_error": r["attempts"][-1]["error"]} for r in results],
    }


def reproduction_probe(hosts: list, job_id: str, waves: int, wave_gap: int) -> list:
    """UA 带 job_id 的复现访问（Logpush 开启期间）。失败请求本身也可能产生日志，不阻断。"""
    ua = f"EdgeProbe-Job/{job_id}"
    summary = [{"provider": h["provider"], "label": h["label"], "base_url": mask_host(h["base"]), "requests": 0, "ok": 0, "statuses": []} for h in hosts]
    for wave in range(max(1, waves)):
        for idx, host in enumerate(hosts):
            for path in host["paths"]:
                res = probe_mod.curl_once(host["base"].rstrip("/") + path, ua, probe_mod.PROBE_TIMEOUT, probe_mod.CONNECT_TIMEOUT)
                entry = summary[idx]
                entry["requests"] += 1
                code = res["http_code"]
                if 200 <= code < 400 and not res["error"]:
                    entry["ok"] += 1
                entry["statuses"].append(code or None)
        if wave < waves - 1 and wave_gap > 0:
            time.sleep(wave_gap)
    return summary


# ----------------------------------------------------------------------------- 决策主流程

def _finish(s3, bucket, job_id, out_dir, result: str, doc: dict, terminal: bool, attempt: int | None = None):
    doc.update({"job_id": job_id, "result": result, "decided_at_utc": now_iso(), "terminal": terminal})
    put_json(s3, bucket, f"jobs/{job_id}/triage.json", doc)
    (out_dir / "r2").mkdir(parents=True, exist_ok=True)
    (out_dir / "r2" / "triage.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    fields = {"triage_result": result}
    if attempt is not None:
        fields["log_triage_attempt"] = attempt
    if terminal:
        fields["status"] = result
    elif result == "pending_delay":
        fields["status"] = "pending_delay"
    set_status(s3, bucket, job_id, **fields)
    print(f"[triage] {job_id} -> {result} (terminal={terminal})")
    return result


def run_job(s3, bucket: str, job_id: str, out_dir: Path, skip_pull: bool = False, ai_cmd: str = "") -> str:
    if not skip_pull:
        build_facts(s3, bucket, job_id, out_dir)
    request = read_local_json(out_dir / "r2" / "request.json") or {}
    status = read_local_json(out_dir / "r2" / "status.json") or {}
    anomalies = read_local_json(out_dir / "r2" / "anomalies.json") or {}
    snapshots = read_local_lines(out_dir / "r2" / "snapshots.jsonl")

    prev_triage = get_json(s3, bucket, f"jobs/{job_id}/triage.json") or {}
    if prev_triage.get("result") in TRIAGE_TERMINAL:
        print(f"[skip] {job_id}: triage already terminal ({prev_triage.get('result')})")
        return prev_triage["result"]

    cur = str(status.get("status") or "")
    if cur not in ("probed", "pending_delay", "triaging"):
        print(f"[skip] {job_id}: status={cur!r} not ready for triage")
        return "skipped"

    if ai_cmd:
        print("[hook] --ai-cmd 已收到；AI 日志分析本期预留不接（后续阶段启用）")

    doc = {"gate": {}, "retest": [], "closed_issues": [], "notes": [], "ai_hook": "reserved_not_connected"}
    groups = request.get("groups") or []
    sites = anomalies.get("sites") or []

    # ---- 门控：含 EO 域名 + ALERT 且报告方∈{cloudflare,origin} + open issue ----
    has_eo = any(str(d.get("edgeone_host") or "").strip() for g in groups for d in g.get("domains") or [])
    alert_sites = [s for s in sites if s.get("status") == "ALERT"
                   and any(a.get("reporter") in ("cloudflare", "origin") for a in s.get("anomalies") or [])]
    doc["gate"] = {"has_edgeone_domain": has_eo, "alert_sites_cf_origin": [s["site_key"] for s in alert_sites]}
    if not has_eo or not alert_sites:
        doc["notes"].append("门控不满足：无 EO 域名或无 CF/源站报告的异常 → 无需排查")
        return _finish(s3, bucket, job_id, out_dir, "no_triage_needed", doc, True)

    qualified = []
    for s in alert_sites:
        issue, api_ok = open_issue_for(s["site_key"])
        if not api_ok:
            doc["notes"].append(f"GitHub API 失败（{s['site_key']}）→ triage_deferred，下轮重查（fail-safe）")
            return _finish(s3, bucket, job_id, out_dir, "triage_deferred", doc, False)
        if issue:
            qualified.append((s, issue))
    doc["gate"]["open_issues"] = {s["site_key"]: i["number"] for s, i in qualified}
    if not qualified:
        doc["notes"].append("无 open issue → 无需排查")
        return _finish(s3, bucket, job_id, out_dir, "no_triage_needed", doc, True)

    set_status(s3, bucket, job_id, status="triaging")
    ua = f"EdgeProbe-Job/{job_id}"

    # ---- 复测：原故障目标（CF/源站）+ EO 目标 ----
    failed_targets = {}   # site_key -> [(provider,label,base_url,paths)]
    for s, _issue in qualified:
        key = s["site_key"]
        grp = next((g for g in groups if g.get("group_id") == key), {})
        paths = group_paths(grp)
        lst = []
        for ln in snapshots:
            if str(ln.get("group_id")) != key or ln.get("provider") not in ("cloudflare", "origin"):
                continue
            if any(not o.get("ok") for o in ln.get("objects") or []):
                lst.append((ln.get("provider"), ln.get("domain_label") or "", ln.get("base_url"), paths))
        failed_targets[key] = lst

    eo_targets = {}       # site_key -> [(label,base_url,paths)]
    for s, _issue in qualified:
        key = s["site_key"]
        grp = next((g for g in groups if g.get("group_id") == key), {})
        paths = group_paths(grp)
        eo_targets[key] = [(str(d.get("label") or d.get("edgeone_host")), f"https://{d['edgeone_host']}", paths)
                           for d in grp.get("domains") or [] if str(d.get("edgeone_host") or "").strip()]

    retest_cache = {}

    def retest(base_url, paths):
        if base_url not in retest_cache:
            retest_cache[base_url] = retest_target(base_url, paths, ua)
            doc["retest"].append({"base_url": mask_host(base_url), **{k: retest_cache[base_url][k] for k in ("final_ok", "per_path")}})
        return retest_cache[base_url]

    # ---- 恢复判定：原故障目标全部恢复 → 关 issue（脱敏简评）----
    remaining = []
    for s, issue in qualified:
        key = s["site_key"]
        ft = failed_targets.get(key) or []
        recovered = bool(ft) and all(retest(base, paths)["final_ok"] for _p, _l, base, paths in ft)
        if recovered:
            text = f"### EdgeProbe 本地复测已恢复 · `{key}`\n\n- job：`{job_id}`\n- 时间 (UTC)：`{now_iso()}`\n- 原故障目标本地复测正常，本 Issue 自动关闭。\n- 复测已恢复，自动关闭。"
            if comment_once(issue["number"], job_id, key, "local-recovery", text) and close_issue(issue["number"]):
                doc["closed_issues"].append({"site_key": key, "issue": issue["number"], "reason": "local-recovery"})
            else:
                doc["notes"].append(f"issue #{issue['number']} 关闭/简评失败，下轮重试")
                remaining.append((s, issue))
        else:
            remaining.append((s, issue))
    if not remaining:
        return _finish(s3, bucket, job_id, out_dir, "recovered", doc, True)

    # ---- EO 复测：正常 → eo_normal（故障在 CF/源站侧，不碰 Logpush）----
    eo_fail = []
    for s, _issue in remaining:
        for label, base, paths in eo_targets.get(s["site_key"]) or []:
            r = retest(base, paths)
            if not r["final_ok"]:
                eo_fail.append({"site_key": s["site_key"], "label": label, "base_url": base, "paths": paths})
    if not eo_fail:
        for s, issue in remaining:
            comment_once(issue["number"], job_id, s["site_key"], "triage",
                         f"### EdgeProbe 排查简评 · `{s['site_key']}`\n\n- job：`{job_id}`\n- EO 侧复测正常，故障位于 CF/源站侧。")
        doc["notes"].append("EO 复测正常 → eo_normal，不碰 Logpush")
        return _finish(s3, bucket, job_id, out_dir, "eo_normal", doc, True)

    # ---- Logpush 段（全局单例，本地 flock 单飞）----
    prev_lp = get_json(s3, bucket, f"jobs/{job_id}/logpush.json") or {}
    attempt = int(prev_lp.get("attempt") or 0) + 1
    doc["logpush"] = {"attempt": attempt, "enabled_flag": LOGPUSH_ENABLED}
    if not LOGPUSH_ENABLED:
        doc["notes"].append("Logpush 段未启用（LOGPUSH_ENABLED=false）：WP-4 投递延迟实测通过后接回 → 短路 logpush_skipped")
        return _finish(s3, bucket, job_id, out_dir, "logpush_skipped", doc, True, attempt)

    LOCK_DIR.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(str(LOCK_DIR / "eo-logpush.lock"), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        doc["notes"].append("Logpush 单飞锁被占用 → 本轮跳过，下轮重试（不阻塞其它 job）")
        return _finish(s3, bucket, job_id, out_dir, "lock_busy", doc, False, attempt)

    try:
        return _logpush_section(s3, bucket, job_id, out_dir, request, remaining, eo_fail, failed_targets, attempt, doc, ua)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _logpush_section(s3, bucket, job_id, out_dir, request, remaining, eo_fail, failed_targets, attempt, doc, ua) -> str:
    record = {"job_id": job_id, "attempt": attempt, "on_at_utc": None, "off_at_utc": None, "closed": None,
              "result": None, "error": None, "reproduce": [], "ua": ua}

    # 锁内再查实时状态：已被他人开启 → 先关再开（防残留）
    live = eo_task_status()
    doc["logpush"]["live_status_before"] = live
    if live == "enabled":
        ok, out = logcontrol("off", LC_TIMEOUT)
        doc["notes"].append(f"锁内发现 Logpush 已开启，先关：ok={ok}")
        if not ok:
            record.update({"result": "off_failed", "error": out[:500], "closed": False})
            put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
            for s, issue in remaining:
                comment_once(issue["number"], job_id, s["site_key"], "logpush-off-failed",
                             f"### [P1] EdgeProbe Logpush 可能未关闭 · `{s['site_key']}`\n\n- job：`{job_id}`\n- 残留开关关闭失败，需人工在 EdgeOne 控制台确认该日志推送任务已停。")
            return _finish(s3, bucket, job_id, out_dir, "failed:logpush_off", doc, True, attempt)

    # 1) 开
    ok, out = logcontrol("on", LC_TIMEOUT)
    if not ok:
        record.update({"result": "on_failed", "error": out[:500], "closed": False})
        put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
        doc["logpush"]["error"] = out[:200]
        for s, issue in remaining:
            comment_once(issue["number"], job_id, s["site_key"], "logpush-on-failed",
                         f"### EdgeProbe 排查受阻 · `{s['site_key']}`\n\n- job：`{job_id}`\n- Logpush 开启失败，需人工检查推送任务配置。")
        return _finish(s3, bucket, job_id, out_dir, "failed:logpush_on", doc, True, attempt)
    on_at = datetime.now(timezone.utc)
    record["on_at_utc"] = now_iso(on_at)

    # 2) UA 复现（EO 失败目标 + 原故障目标）
    hosts = [{"provider": "edgeone", "label": t["label"], "base": t["base_url"], "paths": t["paths"]} for t in eo_fail]
    for key, lst in failed_targets.items():
        for provider, label, base, paths in lst:
            hosts.append({"provider": provider, "label": label or provider, "base": base, "paths": paths})
    try:
        record["reproduce"] = reproduction_probe(hosts, job_id, REPRO_WAVES, REPRO_WAVE_GAP)
    except Exception as exc:  # noqa: BLE001 - 复现失败不阻断关开关
        record["error"] = f"reproduce probe error: {exc}"

    # 3) 等日志落地（窗口 WAIT_SECONDS，轮询 POLL_SECONDS，命中后 settle 再列一次）
    deadline = time.monotonic() + WAIT_SECONDS
    found = []
    while True:
        found = list_landing_keys(s3, bucket, on_at, datetime.now(timezone.utc))
        if found:
            time.sleep(max(0, SETTLE_SECONDS))
            found = list_landing_keys(s3, bucket, on_at, datetime.now(timezone.utc))
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(max(1, min(POLL_SECONDS, max(1, int(deadline - time.monotonic())))))

    # 4) 关（重试 0/3/10/30s）
    closed, last_out = False, ""
    for delay in (0, 3, 10, 30):
        if delay:
            time.sleep(delay)
        closed, last_out = logcontrol("off", LC_TIMEOUT)
        if closed:
            break
    off_at = datetime.now(timezone.utc)
    record["off_at_utc"] = now_iso(off_at)
    record["closed"] = closed
    manifest = {"job_id": job_id, "ua": ua, "window_start_utc": now_iso(on_at), "window_end_utc": now_iso(off_at),
                "capture_attempt": attempt, "candidate_keys": found, "candidate_count": len(found),
                "note": "候选=窗口内落地对象；归属由本地按 UA 过滤"}
    if not closed:
        record.update({"result": "off_failed", "error": (last_out or "logcontrol off failed")[:500]})
        put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
        put_json(s3, bucket, f"jobs/{job_id}/logs_manifest.json", manifest)
        for s, issue in remaining:
            comment_once(issue["number"], job_id, s["site_key"], "logpush-off-failed",
                         f"### [P1] EdgeProbe Logpush 可能未关闭 · `{s['site_key']}`\n\n- job：`{job_id}`\n- 关开关重试 4 次仍失败，**需人工在 EdgeOne 控制台确认该日志推送任务已停**（2h 内）。")
        return _finish(s3, bucket, job_id, out_dir, "failed:logpush_off", doc, True, attempt)

    # 5) 终态 + 切片
    if found:
        record["result"] = "logs_captured"
        result = "logs_captured"
    elif attempt >= MAX_CAPTURE_ATTEMPTS:
        record["result"] = "logs_unavailable"
        result = "logs_unavailable"
    else:
        record["result"] = "pending_delay"
        result = "pending_delay"
    put_json(s3, bucket, f"jobs/{job_id}/logpush.json", record)
    put_json(s3, bucket, f"jobs/{job_id}/logs_manifest.json", manifest)
    (out_dir / "r2" / "logpush.json").write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "r2" / "logs_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    doc["logpush"].update({"on_at_utc": record["on_at_utc"], "off_at_utc": record["off_at_utc"], "closed": closed,
                           "candidates": len(found), "result": record["result"]})

    if result == "logs_captured":
        logs = collect_logs(s3, bucket, job_id, out_dir)
        facts = read_local_json(out_dir / "facts.json") or {}
        facts["logs"] = logs
        facts["logpush_result"] = result
        (out_dir / "facts.json").write_text(json.dumps(facts, ensure_ascii=False, indent=2), encoding="utf-8")
        brief = f"已取日志切片（UA 命中 {(logs or {}).get('matched_records', 0)} 条），待分析。"
    elif result == "logs_unavailable":
        brief = "日志未取到（等待窗口内无本任务日志落地）。"
    else:
        brief = None
    if brief:
        for s, issue in remaining:
            comment_once(issue["number"], job_id, s["site_key"], "triage",
                         f"### EdgeProbe 排查简评 · `{s['site_key']}`\n\n- job：`{job_id}`\n- {brief}")
    return _finish(s3, bucket, job_id, out_dir, result, doc, result != "pending_delay", attempt)


def main() -> int:
    parser = argparse.ArgumentParser(description="v2 local triage: gate -> retest -> recover/close or Logpush capture")
    parser.add_argument("--job-id", default=env("JOB_ID"))
    parser.add_argument("--out-root", default="artifacts")
    parser.add_argument("--skip-pull", action="store_true", help="artifacts 已由 scheduler 拉取")
    parser.add_argument("--ai-cmd", default="", help="预留钩子，本期不接")
    args = parser.parse_args()

    job_id = (args.job_id or "").strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    s3 = r2_client()
    out_dir = Path(args.out_root) / job_id
    result = run_job(s3, bucket, job_id, out_dir, skip_pull=args.skip_pull, ai_cmd=args.ai_cmd)
    return 1 if result == "failed:logpush_off" else 0


if __name__ == "__main__":
    sys.exit(main())