#!/usr/bin/env python3
"""v2 probe —— 参数全部来自 R2 的 jobs/<job_id>/request.json，脚本内不写死任何域名 / 图片 / 源站。

输出（R2）：
  jobs/<job_id>/snapshots.jsonl  每行一个 target 的一次探测
  jobs/<job_id>/status.json      status: submitted → probing → probed / failed:probe

snapshots.jsonl 每行字段：
  job_id, group_id, domain_label, provider(edgeone|cloudflare|origin|site), base_url,
  probe_timestamp_utc, round(1), paths,
  warmup: {url, wait_seconds, result{...}} | null,
  avg_response_ms, sample_hit_ratio, object_failure_rate,
  objects: [{url, path, status, ok, elapsed_ms, bytes, cache_header, age, error}]
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    get_json,
    now_iso,
    put_text,
    r2_client,
    set_status,
)

PROBE_TIMEOUT = 10.0
WARMUP_TIMEOUT = 20.0


def probe_url(url: str, timeout: float, ua: str, path: str) -> dict:
    started = time.perf_counter()
    request = urllib.request.Request(url, headers={"User-Agent": ua, "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read()
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            cache_header = (
                headers.get("cf-cache-status")
                or headers.get("eo-cache-status")
                or headers.get("x-cache")
                or headers.get("cache-status")
                or "UNKNOWN"
            )
            return {
                "url": url,
                "path": path,
                "status": resp.status,
                "ok": 200 <= resp.status < 400,
                "elapsed_ms": elapsed_ms,
                "bytes": len(body),
                "cache_header": cache_header,
                "age": headers.get("age"),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        return {
            "url": url,
            "path": path,
            "status": exc.code,
            "ok": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "bytes": 0,
            "cache_header": "ERROR",
            "age": None,
            "error": f"HTTPError:{exc.code}",
        }
    except Exception as exc:  # noqa: BLE001 - 探测失败本身就是数据
        return {
            "url": url,
            "path": path,
            "status": None,
            "ok": False,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "bytes": 0,
            "cache_header": "ERROR",
            "age": None,
            "error": str(exc)[:200],
        }


def probe_target(base_url: str, paths: list, timeout: float, ua: str) -> dict:
    objects = [probe_url(base_url.rstrip("/") + p, timeout, ua, p) for p in paths]
    total = len(objects)
    failed = sum(1 for o in objects if not o["ok"])
    hit_like = sum(1 for o in objects if "HIT" in str(o["cache_header"]).upper())
    avg_ms = round(sum(o["elapsed_ms"] for o in objects) / max(total, 1), 2)
    return {
        "objects": objects,
        "avg_response_ms": avg_ms,
        "sample_hit_ratio": round(hit_like / max(total, 1), 4),
        "object_failure_rate": round(failed / max(total, 1), 4),
    }


def paths_for_group(group: dict) -> list:
    image = str(group.get("image") or "").strip()
    paths = ["/"]
    if image and image != "/":
        paths.append(image if image.startswith("/") else "/" + image)
    return paths


def warmup_origin(origin: str, wait_seconds: int, ua: str):
    if not origin:
        return None
    url = origin.rstrip("/") + "/"
    result = probe_url(url, WARMUP_TIMEOUT, ua, "/")
    if wait_seconds > 0:
        time.sleep(wait_seconds)
    return {"url": url, "wait_seconds": wait_seconds, "result": result}


def collect_lines(request: dict, ua: str, warmup_seconds: int) -> list:
    lines = []
    for group in request.get("groups") or []:
        group_id = str(group.get("group_id") or "")
        paths = paths_for_group(group)
        origin = str(group.get("origin") or "").strip()
        warmup = warmup_origin(origin, warmup_seconds, ua)

        def add_line(provider: str, label: str, base_url: str) -> None:
            target = probe_target(base_url, paths, PROBE_TIMEOUT, ua)
            lines.append(
                {
                    "job_id": request.get("job_id"),
                    "group_id": group_id,
                    "domain_label": label,
                    "provider": provider,
                    "base_url": base_url,
                    "probe_timestamp_utc": now_iso(),
                    "round": 1,
                    "paths": paths,
                    "warmup": warmup,
                    **target,
                }
            )

        if origin:
            add_line("origin", "", origin)
        for domain in group.get("domains") or []:
            edgeone = str(domain.get("edgeone_host") or "").strip()
            cloudflare = str(domain.get("cloudflare_host") or "").strip()
            host = str(domain.get("host") or "").strip()
            label = str(domain.get("label") or "").strip() or edgeone or cloudflare or host
            if edgeone:
                add_line("edgeone", label, f"https://{edgeone}")
            if cloudflare:
                add_line("cloudflare", label, f"https://{cloudflare}")
            if host:
                add_line("site", label, f"https://{host}")
    return lines


def count_targets(groups: list) -> int:
    total = 0
    for g in groups:
        if g.get("origin"):
            total += 1
        for d in g.get("domains") or []:
            total += (1 if d.get("edgeone_host") else 0) + (1 if d.get("cloudflare_host") else 0) + (1 if d.get("host") else 0)
    return total


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe all targets frozen in jobs/<job_id>/request.json")
    parser.add_argument("--job-id", default=env("JOB_ID"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    job_id = (args.job_id or "").strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    ua = env("PROBE_UA", "EdgeProbe/2.0")
    warmup_seconds = int(env("PROBE_WARMUP_SECONDS", "60") or "60")
    s3 = r2_client()

    request = get_json(s3, bucket, f"jobs/{job_id}/request.json")
    if request is None:
        raise SystemExit(f"request.json not found: jobs/{job_id}/request.json")

    groups = request.get("groups") or []
    if args.dry_run:
        print(json.dumps({"job_id": job_id, "groups": len(groups), "targets": count_targets(groups)}, ensure_ascii=False, indent=2))
        return 0

    status = get_json(s3, bucket, f"jobs/{job_id}/status.json") or {}
    if status.get("status") not in ("submitted", "probing"):
        print(f"[skip] job {job_id} status={status.get('status')!r}, nothing to do")
        return 0

    run_id = env("GITHUB_RUN_ID")
    run_url = None
    if run_id:
        run_url = f"{env('GITHUB_SERVER_URL', 'https://github.com')}/{env('GITHUB_REPOSITORY')}/actions/runs/{run_id}"
    set_status(s3, bucket, job_id, status="probing", run_id=run_id or None, run_url=run_url, last_error=None)

    try:
        lines = collect_lines(request, ua, warmup_seconds)
        body = "\n".join(json.dumps(line, ensure_ascii=False) for line in lines)
        put_text(s3, bucket, f"jobs/{job_id}/snapshots.jsonl", body + ("\n" if body else ""), "application/x-ndjson")
        set_status(s3, bucket, job_id, status="probed", snapshots_written=len(lines))
        print(f"[ok] job {job_id}: wrote {len(lines)} snapshot lines")
        return 0
    except Exception as exc:  # noqa: BLE001 - 失败必须落状态，避免 cron 反复重派
        set_status(s3, bucket, job_id, status="failed:probe", last_error=str(exc)[:500])
        raise SystemExit(f"[fail] job {job_id}: {exc}")


if __name__ == "__main__":
    sys.exit(main())
