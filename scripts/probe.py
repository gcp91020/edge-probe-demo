import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ORIGIN_WARMUP_URL = "https://demo.owasp-juice.shop/"
WARMUP_WAIT_SECONDS = 60

TARGETS = [
    ("edgeone", "https://demo1.example.com"),
    ("cloudflare", "https://demo2.example.com"),
    ("origin", "https://demo.owasp-juice.shop"),
]
OBJECTS = ["/", "/assets/public/favicon_180x180.png"]


def probe_url(url: str, timeout: float = 10.0) -> dict:
    start = time.perf_counter()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Gemini-EdgeProbe/1.2", "Cache-Control": "no-cache"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            elapsed_ms = (time.perf_counter() - start) * 1000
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
                "status": resp.status,
                "ok": 200 <= resp.status < 400,
                "elapsed_ms": round(elapsed_ms, 2),
                "bytes": len(body),
                "cache_header": cache_header,
                "age": headers.get("age"),
                "error": None,
            }
    except urllib.error.HTTPError as e:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return {
            "url": url,
            "status": e.code,
            "ok": False,
            "elapsed_ms": round(elapsed_ms, 2),
            "bytes": 0,
            "cache_header": "ERROR",
            "age": None,
            "error": f"HTTPError:{e.code}",
        }
    except Exception as e:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return {
            "url": url,
            "status": None,
            "ok": False,
            "elapsed_ms": round(elapsed_ms, 2),
            "bytes": 0,
            "cache_header": "ERROR",
            "age": None,
            "error": str(e),
        }


def warmup_origin() -> dict:
    started_at = datetime.now(timezone.utc).isoformat()
    result = probe_url(ORIGIN_WARMUP_URL, timeout=20.0)
    time.sleep(WARMUP_WAIT_SECONDS)
    return {
        "started_at_utc": started_at,
        "wait_seconds": WARMUP_WAIT_SECONDS,
        "result": result,
    }


def run_once() -> dict:
    warmup_info = warmup_origin()
    probe_started_utc = datetime.now(timezone.utc).isoformat()
    results = []
    for provider, base in TARGETS:
        obj_records = [probe_url(base.rstrip("/") + obj) for obj in OBJECTS]
        total = len(obj_records)
        failed = sum(1 for r in obj_records if not r["ok"])
        hit_like = sum(
            1 for r in obj_records if "HIT" in str(r["cache_header"]).upper()
        )
        avg_ms = round(sum(r["elapsed_ms"] for r in obj_records) / max(total, 1), 2)
        results.append(
            {
                "provider": provider,
                "base_url": base,
                "avg_response_ms": avg_ms,
                "sample_hit_ratio": round(hit_like / max(total, 1), 4),
                "object_failure_rate": round(failed / max(total, 1), 4),
                "objects": obj_records,
            }
        )
    return {
        "warmup": warmup_info,
        "probe_timestamp_utc": probe_started_utc,
        "targets": results,
    }


if __name__ == "__main__":
    out_dir = Path(os.environ.get("DATA_DIR", "data"))
    out_dir.mkdir(parents=True, exist_ok=True)
    snapshot = run_once()
    jsonl_path = out_dir / "probe_snapshots.jsonl"
    with jsonl_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(snapshot, ensure_ascii=False) + "\n")
    (out_dir / "probe_latest.json").write_text(
        json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"Wrote {jsonl_path}")
    