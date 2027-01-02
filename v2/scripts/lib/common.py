#!/usr/bin/env python3
"""v2 公共小工具：R2(S3) 读写、状态读写、时间与脱敏。被 probe / alert / log_capture / local 复用。"""

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

JOB_ID_RE = re.compile(r"^job-\d{8}-\d{4}-[0-9a-f]{4}$")
DEFAULT_BUCKET = "edgeone-logs"

# 本地 triage 终态（triage.json.result 命中即跳过，幂等依据）；pending_delay / triage_deferred 非终态
TRIAGE_TERMINAL = {
    "no_triage_needed",
    "eo_normal",
    "logs_captured",
    "logs_unavailable",
    "recovered",
    "logpush_skipped",
    "failed:logpush_on",
    "failed:logpush_off",
    "failed:triage",
}


def probe_key(provider: str, label: str) -> str:
    """单域名全量遥测对象键：probe/<provider>__<label>.json（label 缺省回退 provider）。"""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", (label or provider or "target").strip())
    return f"probe/{provider}__{safe}.json"


def now_iso(dt=None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_utc(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def r2_client():
    try:
        import boto3
        from botocore.config import Config
    except ImportError:  # pragma: no cover
        raise SystemExit("boto3 is required: pip install boto3")
    endpoint = env("CF_S3_API_ENDPOINT")
    access_key = env("CF_ACCESS_KEY")
    secret_key = env("CF_SECRET_ACCESS_KEY")
    if not endpoint or not access_key or not secret_key:
        raise SystemExit("missing R2 credentials env: CF_ACCESS_KEY / CF_SECRET_ACCESS_KEY / CF_S3_API_ENDPOINT")
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="auto",
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 3}),
    )


def is_not_found(exc) -> bool:
    code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
    return code in ("NoSuchKey", "404", "NotFound")


def get_text(s3, bucket: str, key: str):
    try:
        obj = s3.get_object(Bucket=bucket, Key=key)
    except Exception as exc:  # botocore ClientError
        if is_not_found(exc):
            return None
        raise
    return obj["Body"].read().decode("utf-8")


def get_json(s3, bucket: str, key: str):
    text = get_text(s3, bucket, key)
    if text is None:
        return None
    return json.loads(text)


def put_text(s3, bucket: str, key: str, text: str, content_type: str) -> None:
    s3.put_object(Bucket=bucket, Key=key, Body=text.encode("utf-8"), ContentType=content_type)


def put_json(s3, bucket: str, key: str, doc) -> None:
    put_text(s3, bucket, key, json.dumps(doc, ensure_ascii=False, indent=2), "application/json")


def set_status(s3, bucket: str, job_id: str, **fields) -> dict:
    key = f"jobs/{job_id}/status.json"
    status = get_json(s3, bucket, key) or {"job_id": job_id}
    status.update(fields)
    status["updated_at_utc"] = now_iso()
    put_json(s3, bucket, key, status)
    return status


def mask_host(url) -> str:
    """把 https://demo1.a.example.com/path 变成 https://demo1.***/path，用于 issue / 企微等离开 R2 的文本。"""
    if not url:
        return ""
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return str(url)
    host = parts.netloc
    if not host:
        return str(url)
    head = host.split(".")[0]
    masked = f"{head}.***" if head else "***"
    suffix = parts.path or "/"
    if parts.query:
        suffix += "?" + parts.query
    return f"{parts.scheme}://{masked}{suffix}" if parts.scheme else f"{masked}{suffix}"


def sorted_labels(site_key: str):
    return ["edge-alert", f"site:{site_key}"]
