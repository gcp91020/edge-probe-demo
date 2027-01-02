#!/usr/bin/env python3
"""v2 probe —— curl 深度采集。参数全部来自 R2 的 jobs/<job_id>/request.json，脚本内不写死任何域名 / 图片 / 源站。

每个目标 × 每个路径执行 PROBE_ATTEMPTS(3) 次 attempt（间隔 PROBE_RETRY_BACKOFF=0,5,15s），
每次 attempt 用 curl 子进程采集：分阶段耗时(DNS/TCP/TLS/TTFB/总)、TLS 校验、全量响应头、
逐跳重定向链(≤5 跳，超跳或 URL 重复判 redirect_loop)、出口 IP。主探测 UA=EdgeProbe-Job/<job_id>。

输出（R2）：
  jobs/<job_id>/probe/<provider>__<label>.json  单域名全量遥测（attempts[] 全保留）
  jobs/<job_id>/egress.json                     本次 runner 出口 IP/地域/colo（每 job 一份）
  jobs/<job_id>/snapshots.jsonl                 兼容汇总行（每 target 一行，alert 沿用）
  jobs/<job_id>/status.json                     submitted → probing → probed / failed:probe

snapshots.jsonl 每行字段：
  job_id, group_id, domain_label, provider(edgeone|cloudflare|origin|site), base_url,
  probe_timestamp_utc, round(1), paths, warmup,
  avg_response_ms, sample_hit_ratio, object_failure_rate,
  objects: [{url, path, status, ok, elapsed_ms, bytes, cache_header, age, error,
             final_ok, recovered_on_retry, redirect_loop, redirect_chain, attempts[]}]
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urljoin

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    get_json,
    now_iso,
    probe_key,
    put_json,
    put_text,
    r2_client,
    set_status,
)

PROBE_TIMEOUT = float(env("PROBE_TIMEOUT", "10") or "10")
CONNECT_TIMEOUT = float(env("PROBE_CONNECT_TIMEOUT", "5") or "5")
WARMUP_TIMEOUT = 20.0
MAX_HOPS = 5
ATTEMPTS = max(1, int(env("PROBE_ATTEMPTS", "3") or "3"))
BACKOFF = [int(x) for x in (env("PROBE_RETRY_BACKOFF", "0,5,15") or "0,5,15").split(",")]
EGRESS_TRACE_URL = env("EGRESS_TRACE_URL", "https://www.cloudflare.com/cdn-cgi/trace")
REDIRECT_CODES = (301, 302, 303, 307, 308)


def _parse_headers(path: str) -> dict:
    """读 curl -D 输出，取最后一个头块，键小写；重复键合并。"""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    blocks = [b for b in text.replace("\r\n", "\n").split("\n\n") if b.strip()]
    if not blocks:
        return {}
    headers: dict = {}
    for line in blocks[-1].splitlines()[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        headers[k] = f"{headers[k]}, {v}" if k in headers else v
    return headers


def curl_once(url: str, ua: str, timeout: float, connect_timeout: float) -> dict:
    """单次 curl 请求（不跟随重定向）。失败本身就是数据，不抛异常。"""
    started = time.perf_counter()
    hdr_fd, hdr_path = tempfile.mkstemp(suffix=".hdr", prefix="ep-hdr-")
    os.close(hdr_fd)
    cmd = [
        "curl", "-sS", "-o", os.devnull, "-D", hdr_path,
        "--max-redirs", "0",
        "--connect-timeout", str(connect_timeout),
        "--max-time", str(timeout),
        "-A", ua,
        "-H", "Cache-Control: no-cache",
        "-w", "%{json}",
        url,
    ]
    metrics: dict = {}
    error = None
    headers: dict = {}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        if proc.stdout.strip():
            try:
                metrics = json.loads(proc.stdout)
            except json.JSONDecodeError:
                error = f"bad curl -w output: {proc.stdout[:120]}"
        if proc.returncode != 0:
            error = (proc.stderr or "").strip()[:200] or f"curl exit {proc.returncode}"
        headers = _parse_headers(hdr_path)
    except subprocess.TimeoutExpired:
        error = f"curl subprocess timeout after {timeout + 5}s"
    except Exception as exc:  # noqa: BLE001 - 探测失败本身就是数据
        error = str(exc)[:200]
    finally:
        try:
            os.unlink(hdr_path)
        except OSError:
            pass
    code = int(metrics.get("http_code") or 0)
    cache_header = (
        headers.get("cf-cache-status")
        or headers.get("eo-cache-status")
        or headers.get("x-cache")
        or headers.get("cache-status")
        or "UNKNOWN"
    )
    return {
        "http_code": code,
        "error": error,
        "bytes": int(metrics.get("size_download") or 0),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        "time_namelookup": metrics.get("time_namelookup", 0),
        "time_connect": metrics.get("time_connect", 0),
        "time_appconnect": metrics.get("time_appconnect", 0),
        "time_starttransfer": metrics.get("time_starttransfer", 0),
        "time_total": metrics.get("time_total", 0),
        "ssl_verify_result": metrics.get("ssl_verify_result", 0),
        "http_version": str(metrics.get("http_version") or ""),
        "remote_ip": metrics.get("remote_ip") or "",
        "remote_port": metrics.get("remote_port") or 0,
        "headers": headers,
        "cache_header": cache_header,
        "age": headers.get("age"),
        "server": headers.get("server"),
        "via": headers.get("via"),
        "location": headers.get("location") or metrics.get("redirect_url") or "",
    }


def probe_attempt(url: str, ua: str, timeout: float, connect_timeout: float, attempt_no: int) -> dict:
    """一次 attempt：手动逐跳跟随重定向（≤5 跳），记录链；超跳或 URL 重复判 redirect_loop。"""
    started_at = now_iso()
    wall_start = time.perf_counter()
    chain = []
    seen = set()
    current = url
    loop = False
    last = None
    for _ in range(MAX_HOPS):
        if current in seen:
            loop = True
            break
        seen.add(current)
        res = curl_once(current, ua, timeout, connect_timeout)
        chain.append(
            {"url": current, "status": res["http_code"], "location": res["location"] or None, "elapsed_ms": res["elapsed_ms"]}
        )
        last = res
        if res["http_code"] in REDIRECT_CODES and res["location"]:
            current = urljoin(current, res["location"])
            continue
        break
    if last is None:  # 首跳即 URL 重复（理论上不可能），兜底
        last = curl_once(url, ua, timeout, connect_timeout)
        chain.append({"url": url, "status": last["http_code"], "location": last["location"] or None, "elapsed_ms": last["elapsed_ms"]})
    elif last["http_code"] in REDIRECT_CODES and last["location"]:
        loop = True  # 5 跳后仍在重定向
    error = last["error"] or ("redirect_loop" if loop else None)
    ok = (200 <= last["http_code"] < 400) and not error and not loop
    return {
        "attempt_no": attempt_no,
        "started_at_utc": started_at,
        "finished_at_utc": now_iso(),
        "http_code": last["http_code"],
        "ok": ok,
        "error": error,
        "bytes": last["bytes"],
        "elapsed_ms": round((time.perf_counter() - wall_start) * 1000, 2),
        "time_namelookup": last["time_namelookup"],
        "time_connect": last["time_connect"],
        "time_appconnect": last["time_appconnect"],
        "time_starttransfer": last["time_starttransfer"],
        "time_total": last["time_total"],
        "ssl_verify_result": last["ssl_verify_result"],
        "http_version": last["http_version"],
        "remote_ip": last["remote_ip"],
        "remote_port": last["remote_port"],
        "headers": last["headers"],
        "cache_header": last["cache_header"],
        "age": last["age"],
        "server": last["server"],
        "via": last["via"],
        "redirect_chain": chain,
        "redirect_loop": loop,
    }


def probe_path(base_url: str, path: str, ua: str, attempts: int, backoff: list) -> dict:
    url = base_url.rstrip("/") + path
    results = []
    for i in range(attempts):
        delay = backoff[min(i, len(backoff) - 1)] if backoff else 0
        if i > 0 and delay > 0:
            time.sleep(delay)
        results.append(probe_attempt(url, ua, PROBE_TIMEOUT, CONNECT_TIMEOUT, i + 1))
    final_ok = results[-1]["ok"]
    recovered = (not results[0]["ok"]) and any(a["ok"] for a in results[1:])
    return {
        "path": path,
        "url": url,
        "attempts": results,
        "final_ok": final_ok,
        "recovered_on_retry": recovered,
        "redirect_loop": any(a["redirect_loop"] for a in results),
    }


def _compact_attempt(a: dict) -> dict:
    keep = (
        "attempt_no", "http_code", "ok", "error", "bytes", "elapsed_ms",
        "time_namelookup", "time_connect", "time_appconnect", "time_starttransfer", "time_total",
        "ssl_verify_result", "remote_ip", "http_version", "redirect_loop",
    )
    return {k: a.get(k) for k in keep}


def snapshot_objects(results: list) -> list:
    objects = []
    for r in results:
        final = r["attempts"][-1]
        objects.append(
            {
                "url": r["url"],
                "path": r["path"],
                "status": final["http_code"] or None,
                "ok": r["final_ok"],
                "elapsed_ms": final["elapsed_ms"],
                "bytes": final["bytes"],
                "cache_header": final["cache_header"],
                "age": final["age"],
                "error": final["error"],
                "final_ok": r["final_ok"],
                "recovered_on_retry": r["recovered_on_retry"],
                "redirect_loop": r["redirect_loop"],
                "redirect_chain": final["redirect_chain"],
                "attempts": [_compact_attempt(a) for a in r["attempts"]],
            }
        )
    return objects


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
    res = curl_once(url, ua, WARMUP_TIMEOUT, CONNECT_TIMEOUT)
    result = {
        "url": url,
        "path": "/",
        "status": res["http_code"] or None,
        "ok": 200 <= res["http_code"] < 400 and not res["error"],
        "elapsed_ms": res["elapsed_ms"],
        "bytes": res["bytes"],
        "cache_header": res["cache_header"],
        "age": res["age"],
        "error": res["error"],
    }
    if wait_seconds > 0:
        time.sleep(wait_seconds)
    return {"url": url, "wait_seconds": wait_seconds, "result": result}


def collect_egress(ua: str) -> dict:
    doc = {"fetched_at_utc": now_iso(), "url": EGRESS_TRACE_URL}
    try:
        proc = subprocess.run(
            ["curl", "-sS", "--connect-timeout", str(CONNECT_TIMEOUT), "--max-time", str(PROBE_TIMEOUT), "-A", ua, EGRESS_TRACE_URL],
            capture_output=True, text=True, timeout=PROBE_TIMEOUT + 5,
        )
        if proc.returncode != 0:
            doc["error"] = (proc.stderr or "").strip()[:200] or f"curl exit {proc.returncode}"
            return doc
        # trace 输出为 key=value 行（ip / loc / colo / warp / ts ...）
        for line in (proc.stdout or "").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                doc[k.strip()] = v.strip()
    except Exception as exc:  # noqa: BLE001
        doc["error"] = str(exc)[:200]
    return doc


def collect(request: dict, ua: str, warmup_seconds: int, s3, bucket: str, job_id: str) -> list:
    lines = []
    for group in request.get("groups") or []:
        group_id = str(group.get("group_id") or "")
        paths = paths_for_group(group)
        origin = str(group.get("origin") or "").strip()
        warmup = warmup_origin(origin, warmup_seconds, ua)

        def add_target(provider: str, label: str, base_url: str) -> None:
            results = [probe_path(base_url, p, ua, ATTEMPTS, BACKOFF) for p in paths]
            key = probe_key(provider, label)
            put_json(
                s3, bucket, f"jobs/{job_id}/{key}",
                {
                    "job_id": job_id,
                    "group_id": group_id,
                    "provider": provider,
                    "domain_label": label,
                    "base_url": base_url,
                    "ua": ua,
                    "paths": paths,
                    "warmup": warmup,
                    "probe_timestamp_utc": now_iso(),
                    "attempts_per_path": ATTEMPTS,
                    "results": results,
                },
            )
            objects = snapshot_objects(results)
            total = len(objects)
            failed = sum(1 for o in objects if not o["ok"])
            hit_like = sum(1 for o in objects if "HIT" in str(o["cache_header"]).upper())
            avg_ms = round(sum(o["elapsed_ms"] for o in objects) / max(total, 1), 2)
            lines.append(
                {
                    "job_id": job_id,
                    "group_id": group_id,
                    "domain_label": label,
                    "provider": provider,
                    "base_url": base_url,
                    "probe_timestamp_utc": now_iso(),
                    "round": 1,
                    "paths": paths,
                    "warmup": warmup,
                    "avg_response_ms": avg_ms,
                    "sample_hit_ratio": round(hit_like / max(total, 1), 4),
                    "object_failure_rate": round(failed / max(total, 1), 4),
                    "objects": objects,
                }
            )

        if origin:
            add_target("origin", "origin", origin)
        for domain in group.get("domains") or []:
            edgeone = str(domain.get("edgeone_host") or "").strip()
            cloudflare = str(domain.get("cloudflare_host") or "").strip()
            host = str(domain.get("host") or "").strip()
            label = str(domain.get("label") or "").strip() or edgeone or cloudflare or host
            if edgeone:
                add_target("edgeone", label, f"https://{edgeone}")
            if cloudflare:
                add_target("cloudflare", label, f"https://{cloudflare}")
            if host:
                add_target("site", label, f"https://{host}")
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
    parser = argparse.ArgumentParser(description="Probe all targets frozen in jobs/<job_id>/request.json (curl deep telemetry)")
    parser.add_argument("--job-id", default=env("JOB_ID"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    job_id = (args.job_id or "").strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    ua = env("PROBE_UA") or f"EdgeProbe-Job/{job_id}"
    warmup_seconds = int(env("PROBE_WARMUP_SECONDS", "60") or "60")
    s3 = r2_client()

    request = get_json(s3, bucket, f"jobs/{job_id}/request.json")
    if request is None:
        raise SystemExit(f"request.json not found: jobs/{job_id}/request.json")

    groups = request.get("groups") or []
    if args.dry_run:
        print(json.dumps({"job_id": job_id, "groups": len(groups), "targets": count_targets(groups), "ua": ua, "attempts": ATTEMPTS}, ensure_ascii=False, indent=2))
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
        put_json(s3, bucket, f"jobs/{job_id}/egress.json", collect_egress(ua))
        lines = collect(request, ua, warmup_seconds, s3, bucket, job_id)
        body = "\n".join(json.dumps(line, ensure_ascii=False) for line in lines)
        put_text(s3, bucket, f"jobs/{job_id}/snapshots.jsonl", body + ("\n" if body else ""), "application/x-ndjson")
        set_status(s3, bucket, job_id, status="probed", snapshots_written=len(lines))
        print(f"[ok] job {job_id}: wrote {len(lines)} snapshot lines + probe/*.json + egress.json")
        return 0
    except Exception as exc:  # noqa: BLE001 - 失败必须落状态，避免 cron 反复重派
        set_status(s3, bucket, job_id, status="failed:probe", last_error=str(exc)[:500])
        raise SystemExit(f"[fail] job {job_id}: {exc}")


if __name__ == "__main__":
    sys.exit(main())