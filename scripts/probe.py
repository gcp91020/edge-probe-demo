import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ORIGIN_WARMUP_URL = "https://demo.owasp-juice.shop/"
ORIGIN_BASE_URL = "https://demo.owasp-juice.shop"
WARMUP_WAIT_SECONDS = 60

# Real acceleration domain is injected via DOMAIN_NAME (GitHub Secret / local logcontrol.env).
# Repository code and snapshots only ever contain the placeholder example.com.
REDACTED_DOMAIN = "example.com"
DOMAIN_NAME = os.environ.get("DOMAIN_NAME", REDACTED_DOMAIN).strip() or REDACTED_DOMAIN


def build_targets(domain: str) -> list[tuple[str, str]]:
    return [
        ("edgeone", f"https://demo1.{domain}"),
        ("cloudflare", f"https://demo2.{domain}"),
        ("origin", ORIGIN_BASE_URL),
    ]


TARGETS = build_targets(DOMAIN_NAME)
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
    snapshot = {
        "warmup": warmup_info,
        "probe_timestamp_utc": probe_started_utc,
        "targets": results,
    }
    # Never persist the real domain in committed snapshots.
    if DOMAIN_NAME != REDACTED_DOMAIN:
        raw = json.dumps(snapshot, ensure_ascii=False).replace(DOMAIN_NAME, REDACTED_DOMAIN)
        snapshot = json.loads(raw)
    return snapshot


if __name__ == "__main__":
    if DOMAIN_NAME == REDACTED_DOMAIN:
        print(
            "[WARN] DOMAIN_NAME not set; probing placeholder example.com. "
            "Set GitHub Secret DOMAIN_NAME (or local env) before real runs.",
            file=sys.stderr,
        )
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
    