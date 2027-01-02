#!/usr/bin/env python3
"""v2 本地拉取 —— 按 job_id 从 R2 下载产物到 artifacts/<job_id>/r2/，按 UA 过滤日志切片到 raw/，
生成机器可读 facts.json。**不渲染报告、不回写状态**（报告功能本期暂缓，见 pull_and_report.py --report）。

供 scheduler.py / triage.py 调用，也可独立运行：
  set -a; source ~/cloudflare/edgeone-control/logcontrol.env; set +a
  python3 v2/local/pull_facts.py --job-id job-20270102-1212-b7cf

目录产物：
  artifacts/<job_id>/r2/jobs/<job_id>/*   R2 原样下载（覆盖写，幂等）
  artifacts/<job_id>/raw/<landing>.jsonl  UA 命中记录
  artifacts/<job_id>/logs_stats.json      日志候选/命中统计（有 logpush 时）
  artifacts/<job_id>/facts.json           机器可读事实
"""

import argparse
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
from lib.common import (  # noqa: E402
    DEFAULT_BUCKET,
    JOB_ID_RE,
    env,
    get_text,
    now_iso,
    r2_client,
)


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
    """按 logs_manifest 的候选 key 下载落地区对象，UA 含 job_id 的记录切片到 raw/。"""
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


def build_facts(s3, bucket: str, job_id: str, out_dir: Path) -> dict:
    """下载 + 切片 + facts.json。out_dir 不存在则创建。无产物时抛 SystemExit。"""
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
    return facts


def main() -> int:
    parser = argparse.ArgumentParser(description="Pull job artifacts from R2 into artifacts/<job_id>/ + facts.json (no report)")
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--out-root", default="artifacts")
    args = parser.parse_args()

    job_id = args.job_id.strip()
    if not JOB_ID_RE.match(job_id):
        raise SystemExit(f"invalid job_id: {job_id!r}")

    bucket = env("R2_BUCKET", DEFAULT_BUCKET)
    s3 = r2_client()
    out_dir = Path(args.out_root) / job_id
    facts = build_facts(s3, bucket, job_id, out_dir)
    print(f"[ok] artifacts/{job_id}/facts.json (files={len(facts['files'])}, targets={len(facts['targets'])}, logs={'yes' if facts['logs'] else 'no'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())