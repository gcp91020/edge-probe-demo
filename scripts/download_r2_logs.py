import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_ENV_FILE = "/Users/yxiao/cloudflare/edgeone-control/logcontrol.env"
DEFAULT_BUCKET = "edgeone-logs"
TS_FILENAME_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2})-(\d{2})-(\d{2})(?:-(\d{1,3}))?Z"
)
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def load_env_file(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if (val.startswith('"') and val.endswith('"')) or (
            val.startswith("'") and val.endswith("'")
        ):
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _s3v4_headers(
    method: str,
    endpoint: str,
    bucket: str,
    access_key: str,
    secret_key: str,
    object_key: str = "",
    query: dict[str, str] | None = None,
    region: str = "auto",
) -> tuple[str, dict[str, str]]:
    parsed = urllib.parse.urlparse(endpoint.strip().rstrip("/"))
    base_path = parsed.path.rstrip("/")
    # If endpoint already includes /<bucket>, avoid duplicating it
    if base_path.endswith(f"/{bucket}"):
        base_path = base_path[: -len(f"/{bucket}")]

    path_parts = [base_path] if base_path else []
    path_parts.append(f"/{urllib.parse.quote(bucket, safe='')}")
    if object_key:
        path_parts.append(f"/{urllib.parse.quote(object_key.lstrip('/'), safe='/~-_.')}")
    canonical_uri = "".join(path_parts)
    if not canonical_uri.startswith("/"):
        canonical_uri = "/" + canonical_uri

    qitems = sorted((k, v) for k, v in (query or {}).items())
    canonical_qs = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in qitems
    )

    host = parsed.netloc
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{EMPTY_SHA256}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        [method, canonical_uri, canonical_qs, canonical_headers, signed_headers, EMPTY_SHA256]
    )

    cred_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            cred_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    url = f"{parsed.scheme}://{host}{canonical_uri}"
    if canonical_qs:
        url += f"?{canonical_qs}"

    headers = {
        "Host": host,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": EMPTY_SHA256,
        "Authorization": auth_header,
        "User-Agent": "EdgeProbe-R2LogDownloader/1.1",
    }
    return url, headers


def s3_request(
    endpoint: str,
    bucket: str,
    access_key: str,
    secret_key: str,
    object_key: str = "",
    query: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> bytes:
    last_err: urllib.error.URLError | None = None
    for attempt in range(3):
        # Regenerate SigV4 headers per attempt so timestamp/signature stay fresh.
        url, headers = _s3v4_headers(
            method="GET",
            endpoint=endpoint,
            bucket=bucket,
            access_key=access_key,
            secret_key=secret_key,
            object_key=object_key,
            query=query,
        )
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"R2 S3 HTTP {e.code} on {object_key or bucket}: {body}") from None
        except urllib.error.URLError as e:
            last_err = e
            if attempt < 2:
                time.sleep(1 + attempt * 2)
                continue
    reason = last_err.reason if last_err is not None else "unknown"
    raise RuntimeError(f"R2 S3 network error after 3 attempts: {reason}") from None


def list_r2_objects_s3(
    endpoint: str,
    bucket: str,
    access_key: str,
    secret_key: str,
    prefix: str,
    max_keys: int = 1000,
) -> list[dict]:
    items: list[dict] = []
    continuation_token: str | None = None
    while True:
        query = {"list-type": "2", "prefix": prefix, "max-keys": str(max_keys)}
        if continuation_token:
            query["continuation-token"] = continuation_token
        raw = s3_request(endpoint, bucket, access_key, secret_key, query=query)
        root = ET.fromstring(raw)
        # Strip XML namespace if present
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}", 1)[0] + "}"
        for content in root.findall(f"{ns}Contents"):
            key_el = content.find(f"{ns}Key")
            lm_el = content.find(f"{ns}LastModified")
            sz_el = content.find(f"{ns}Size")
            if key_el is not None and key_el.text:
                items.append(
                    {
                        "key": key_el.text,
                        "uploaded": lm_el.text if lm_el is not None else None,
                        "size": int(sz_el.text) if (sz_el is not None and sz_el.text) else 0,
                    }
                )
        trunc_el = root.find(f"{ns}IsTruncated")
        tok_el = root.find(f"{ns}NextContinuationToken")
        if (
            trunc_el is not None
            and (trunc_el.text or "").lower() == "true"
            and tok_el is not None
            and tok_el.text
        ):
            continuation_token = tok_el.text
        else:
            break
    return items


def download_r2_object_s3(
    endpoint: str,
    bucket: str,
    access_key: str,
    secret_key: str,
    key: str,
    dest: Path,
) -> int:
    data = s3_request(endpoint, bucket, access_key, secret_key, object_key=key)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return len(data)


def parse_utc(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_object_ts(obj: dict) -> datetime | None:
    key = str(obj.get("key", ""))
    m = TS_FILENAME_RE.search(key)
    if m:
        y, mo, d, h, mi, s, ms = m.groups()
        micro = int((ms or "0").ljust(3, "0")[:3]) * 1000
        try:
            return datetime(
                int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=timezone.utc
            )
        except ValueError:
            pass
    uploaded = obj.get("uploaded")
    if isinstance(uploaded, str):
        try:
            return parse_utc(uploaded)
        except ValueError:
            pass
    return None


def date_prefixes_between(start: datetime, end: datetime) -> list[str]:
    cur = start.date()
    last = end.date()
    prefixes: list[str] = []
    while cur <= last:
        prefixes.append(cur.strftime("%Y/%m/%d/"))
        cur += timedelta(days=1)
    return prefixes


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Poll and download EdgeOne JSON logs from Cloudflare R2 via S3v4 API (zero deps)"
    )
    parser.add_argument("--env-file", default=os.environ.get("LOGCONTROL_ENV_FILE", DEFAULT_ENV_FILE))
    parser.add_argument("--bucket", default=os.environ.get("R2_BUCKET", DEFAULT_BUCKET))
    parser.add_argument("--prefix-root", default=os.environ.get("R2_PREFIX_ROOT", ""))
    parser.add_argument("--start-utc", required=False, help="ISO-8601 UTC start timestamp")
    parser.add_argument("--end-utc", required=False, help="ISO-8601 UTC end timestamp (optional)")
    parser.add_argument("--lookback-seconds", type=int, default=5)
    parser.add_argument("--wait-seconds", type=int, default=300, help="Max wait for R2 log delivery (default 300s)")
    parser.add_argument("--poll-interval", type=int, default=15)
    parser.add_argument("--settle-seconds", type=int, default=20, help="Extra wait after first file appears")
    parser.add_argument("--out-dir", default=".logs_cache/manual")
    parser.add_argument("--check-auth", action="store_true", help="Only verify R2 S3 read access")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    load_env_file(Path(args.env_file))
    access_key = (
        os.environ.get("CF_ACCESS_KEY", "").strip()
        or os.environ.get("R2_ACCESS_KEY_ID", "").strip()
    )
    secret_key = (
        os.environ.get("CF_SECRET_ACCESS_KEY", "").strip()
        or os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
    )
    endpoint = (
        os.environ.get("CF_S3_API_ENDPOINT", "").strip()
        or os.environ.get("R2_ENDPOINT", "").strip()
    )
    if not (access_key and secret_key and endpoint):
        print(
            f"Error: Missing CF_ACCESS_KEY / CF_SECRET_ACCESS_KEY / CF_S3_API_ENDPOINT (checked env and {args.env_file})",
            file=sys.stderr,
        )
        return 2

    if args.check_auth:
        prefix = args.prefix_root.strip("/")
        if prefix:
            prefix += "/"
        objs = list_r2_objects_s3(endpoint, args.bucket, access_key, secret_key, prefix=prefix, max_keys=10)
        # Also show latest few keys if checking root
        recent_keys = [o["key"] for o in objs[:10]]
        print(
            json.dumps(
                {
                    "ok": True,
                    "mode": "s3v4",
                    "bucket": args.bucket,
                    "prefix_checked": prefix,
                    "sample_count": len(objs),
                    "sample_keys": recent_keys,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    t_start = parse_utc(args.start_utc) if args.start_utc else (datetime.now(timezone.utc) - timedelta(minutes=10))
    t_filter_start = t_start - timedelta(seconds=args.lookback_seconds)
    deadline = time.monotonic() + max(0, args.wait_seconds)
    t_end_cap = parse_utc(args.end_utc) if args.end_utc else None

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    candidate_roots = [args.prefix_root.strip("/")] if args.prefix_root else ["", args.bucket]
    matched_by_key: dict[str, dict] = {}
    first_found_at: float | None = None
    active_root = candidate_roots[0]

    while True:
        now_utc = datetime.now(timezone.utc)
        t_upper = t_end_cap or (now_utc + timedelta(minutes=1))
        prefixes_date = date_prefixes_between(t_filter_start, t_upper)

        found_this_round: dict[str, dict] = {}
        roots_to_try = [active_root] if matched_by_key else candidate_roots
        for root in roots_to_try:
            root_hits = 0
            for dpref in prefixes_date:
                full_pref = f"{root}/{dpref}" if root else dpref
                for obj in list_r2_objects_s3(
                    endpoint, args.bucket, access_key, secret_key, prefix=full_pref
                ):
                    key = str(obj.get("key", ""))
                    if not key.endswith(".json"):
                        continue
                    ots = extract_object_ts(obj)
                    if ots is None:
                        continue
                    if ots >= t_filter_start and (t_end_cap is None or ots <= t_end_cap):
                        obj["_parsed_ts_utc"] = ots.isoformat()
                        found_this_round[key] = obj
                        root_hits += 1
            if root_hits > 0:
                active_root = root
                break

        matched_by_key.update(found_this_round)

        now_mono = time.monotonic()
        if matched_count := len(matched_by_key):
            if first_found_at is None:
                first_found_at = now_mono
                print(
                    f"[INFO] Found {matched_count} matching log file(s); settling for {args.settle_seconds}s..."
                )
            if (now_mono - first_found_at) >= args.settle_seconds or now_mono >= deadline:
                break
        elif now_mono >= deadline:
            break

        sleep_for = min(args.poll_interval, max(1.0, deadline - now_mono))
        print(
            f"[WAIT] No new EdgeOne logs yet since {t_filter_start.isoformat()} "
            f"(remaining={max(0, int(deadline - now_mono))}s), sleeping {sleep_for:.0f}s..."
        )
        time.sleep(sleep_for)

    sorted_keys = sorted(matched_by_key.keys())
    downloaded: list[dict] = []
    total_bytes = 0

    for key in sorted_keys:
        obj = matched_by_key[key]
        filename = Path(key).name
        dest = out_dir / filename
        if args.dry_run:
            downloaded.append(
                {
                    "key": key,
                    "ts_utc": obj.get("_parsed_ts_utc"),
                    "size": obj.get("size"),
                    "local_path": str(dest),
                    "dry_run": True,
                }
            )
            continue
        nbytes = download_r2_object_s3(endpoint, args.bucket, access_key, secret_key, key, dest)
        total_bytes += nbytes
        downloaded.append(
            {
                "key": key,
                "ts_utc": obj.get("_parsed_ts_utc"),
                "size": nbytes,
                "local_path": str(dest),
            }
        )

    manifest = {
        "bucket": args.bucket,
        "mode": "s3v4",
        "prefix_root_used": active_root,
        "filter_start_utc": t_filter_start.isoformat(),
        "end_utc": t_end_cap.isoformat() if t_end_cap else None,
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "file_count": len(downloaded),
        "total_bytes": total_bytes,
        "files": downloaded,
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
