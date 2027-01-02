#!/usr/bin/env python3
"""v2 incident —— 探测异常信标写入（Actions alert job 内调用）。

仅当 anomalies.json 存在 ALERT 站点组时，写一个独立 JSON 文件（不覆盖共享文件）：
  incidents/<YYYY-MM-DD>/<job_id>.json
最小字段：job_id / detected_at_utc / targets[{domain,status,reason,r2_prefix}] / log_status。
正常（无异常）运行不生成任何 incidents/ 文件。
严禁写入 Token、密钥或原始敏感日志头——本文件只含域名、状态码、规则键与 R2 前缀。

本地由 v2/local/incident_check.py 每 10 分钟只读同步并按 job_id 去重处理。
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.common import DEFAULT_BUCKET, env, get_json, now_iso, r2_client  # noqa: E402


def reason_for(provider: str, keys_by_provider: dict, final: dict) -> str:
    keys = keys_by_provider.get(provider) or []
    if keys:
        return keys[0]
    err = str(final.get("error") or "").strip()
    if err:
        return err[:120]
    return f"http_{final.get('http_code') or 0}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-id", required=True)
    ap.add_argument("--out-dir", default="incidents")
    args = ap.parse_args()
    job_id = args.job_id

    s3 = r2_client()
    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    prefix = f"jobs/{job_id}/"

    anomalies = get_json(s3, bucket, prefix + "anomalies.json") or {}
    alert_sites = [s for s in anomalies.get("sites") or [] if s.get("status") == "ALERT"]
    if not alert_sites:
        print(f"[incident] job {job_id}: no ALERT site; no incident file written")
        return 0

    # 规则键按 provider 归组（availability:edgeone / timeout:edgeone / bytes_zero:site:/x ...）
    keys_by_provider: dict = {}
    for site in alert_sites:
        for a in site.get("anomalies") or []:
            parts = str(a.get("key") or "").split(":")
            if len(parts) >= 2:
                keys_by_provider.setdefault(parts[1], []).append(a["key"])

    request = get_json(s3, bucket, prefix + "request.json") or {}
    log_triage = bool((request.get("options") or {}).get("log_triage"))

    targets: list = []
    seen = set()
    listed = s3.list_objects_v2(Bucket=bucket, Prefix=prefix + "probe/")
    for item in listed.get("Contents") or []:
        doc = get_json(s3, bucket, item["Key"]) or {}
        provider = str(doc.get("provider") or "")
        for r in doc.get("results") or []:
            attempts = r.get("attempts") or []
            if not attempts:
                continue
            final = attempts[-1]
            failed = (not r.get("final_ok")) or (final.get("http_code") == 200 and final.get("bytes") == 0)
            if not failed:
                continue
            domain = urlparse(str(r.get("url") or "")).hostname or str(doc.get("domain_label") or "unknown")
            reason = reason_for(provider, keys_by_provider, final)
            dedup = (domain, reason)
            if dedup in seen:
                continue
            seen.add(dedup)
            targets.append({
                "domain": domain,
                "status": final.get("http_code") or 0,
                "reason": reason,
                "r2_prefix": prefix,
            })

    # 数据级异常（如无快照）没有具体失败对象时，仍要产出信标
    if not targets:
        first_key = (alert_sites[0].get("anomalies") or [{}])[0].get("key", "data:unknown")
        targets.append({
            "domain": str(alert_sites[0].get("site_key") or "unknown"),
            "status": 0,
            "reason": first_key,
            "r2_prefix": prefix,
        })

    incident = {
        "job_id": job_id,
        "detected_at_utc": now_iso(),
        "targets": targets[:20],
        "log_status": "pending_delay" if log_triage else "none",
    }
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = Path(args.out_dir) / day / f"{job_id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(incident, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[incident] wrote {out} ({len(targets)} targets, log_status={incident['log_status']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())