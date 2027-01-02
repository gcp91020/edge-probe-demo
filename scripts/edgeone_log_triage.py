import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_LOGCONTROL = "/Users/yxiao/cloudflare/edgeone-control/logcontrol.sh"
DEFAULT_ENV_FILE = "/Users/yxiao/cloudflare/edgeone-control/logcontrol.env"
DEFAULT_WECOM_ENV_FILE = DEFAULT_ENV_FILE
REDACTED_DOMAIN = "example.com"
EDGEONE_PATHS = ["/", "/assets/public/favicon_180x180.png"]
MAX_WECOM_CONTENT_BYTES = 3800


def edgeone_urls(domain: str) -> list[str]:
    """Build real probe URLs from DOMAIN_NAME; never hardcode the domain in code."""
    return [f"https://demo1.{domain}{path}" for path in EDGEONE_PATHS]


def dump_result(result: dict, domain: str) -> str:
    """Serialize triage bundle with the real domain masked as example.com."""
    text = dump_result(result, domain)
    if domain and domain != REDACTED_DOMAIN:
        text = text.replace(domain, REDACTED_DOMAIN)
    return text


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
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


def probe_edgeone(url: str, user_agent: str, timeout: float = 10.0) -> dict:
    start = time.perf_counter()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": user_agent, "Cache-Control": "no-cache"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return {
                "url": url,
                "status": resp.status,
                "ok": 200 <= resp.status < 400 and len(body) > 0,
                "elapsed_ms": elapsed_ms,
                "bytes": len(body),
                "eo_log_uuid": headers.get("eo-log-uuid"),
                "eo_cache_status": headers.get("eo-cache-status"),
                "content_type": headers.get("content-type"),
                "error": None if len(body) > 0 else "EmptyBody",
            }
    except urllib.error.HTTPError as e:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return {
            "url": url,
            "status": e.code,
            "ok": False,
            "elapsed_ms": elapsed_ms,
            "bytes": 0,
            "eo_log_uuid": headers.get("eo-log-uuid"),
            "eo_cache_status": headers.get("eo-cache-status"),
            "content_type": headers.get("content-type"),
            "error": f"HTTPError:{e.code}",
        }
    except Exception as e:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "url": url,
            "status": None,
            "ok": False,
            "elapsed_ms": elapsed_ms,
            "bytes": 0,
            "eo_log_uuid": None,
            "eo_cache_status": None,
            "content_type": None,
            "error": f"{type(e).__name__}: {e}",
        }


def run_logcontrol(script: str, action: str) -> tuple[bool, str]:
    res = subprocess.run(
        ["bash", script, action],
        capture_output=True,
        text=True,
        timeout=45,
    )
    out = (res.stdout + "\n" + res.stderr).strip()
    ok = res.returncode == 0 and "[EO] OK" in res.stdout
    return ok, out[:1000]


def resolve_wecom_webhook(fallback_env_file: Path | None = None) -> str:
    """Prefer WECOM_WEBHOOK_URL; fall back to WE_COM_ROBOT in logcontrol.env."""
    url = os.environ.get("WECOM_WEBHOOK_URL", "").strip()
    if not url and fallback_env_file is not None and fallback_env_file.exists():
        load_env_file(fallback_env_file)
        url = os.environ.get("WECOM_WEBHOOK_URL", "").strip()
    if not url:
        url = os.environ.get("WE_COM_ROBOT", "").strip()
        if url:
            os.environ["WECOM_WEBHOOK_URL"] = url
    return url


def send_wecom_markdown(
    content: str,
    env_file: Path,
    dry_run: bool = False,
    fallback_env_file: Path | None = None,
) -> None:
    load_env_file(env_file)
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_WECOM_CONTENT_BYTES:
        content = (
            encoded[: MAX_WECOM_CONTENT_BYTES - 30].decode("utf-8", errors="ignore")
            + "\n...（内容已截断）"
        )
    payload = {"msgtype": "markdown", "markdown": {"content": content}}
    if dry_run:
        print("[DRY-RUN] WeCom payload:")
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    webhook_url = resolve_wecom_webhook(fallback_env_file)
    if not webhook_url:
        print(
            "[WARN] WECOM_WEBHOOK_URL / WE_COM_ROBOT not set; skipping WeCom notification.",
            file=sys.stderr,
        )
        return

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            if body.get("errcode") != 0:
                raise RuntimeError(
                    f"WeCom error: errcode={body.get('errcode')}, errmsg={body.get('errmsg')}"
                )
            print("WeCom completion notification sent (errcode=0).")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"WeCom HTTP error: {e.code}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"WeCom network error: {e.reason}") from None


def decide_action(alert_targets: list[str], force_logpush: bool) -> str:
    if force_logpush:
        return "run_logpush"
    tset = {t.strip().lower() for t in alert_targets if t.strip()}
    if not tset:
        return "skip_no_targets"
    if "edgeone" in tset:
        return "run_logpush"
    if "cloudflare" in tset or "origin" in tset or "origin-warmup" in tset:
        return "verify_edgeone_first"
    return "skip_non_link_alert"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="EdgeOne-only incident triage with mandatory Logpush shutdown and R2 download"
    )
    parser.add_argument("--repo-dir", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--alert-targets", default="", help="Comma-separated anomaly targets (e.g. cloudflare,edgeone)")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--logcontrol-script", default=DEFAULT_LOGCONTROL)
    parser.add_argument("--env-file", default=DEFAULT_ENV_FILE)
    parser.add_argument("--wecom-env-file", default=DEFAULT_WECOM_ENV_FILE)
    parser.add_argument("--wait-seconds", type=int, default=300)
    parser.add_argument("--poll-interval", type=int, default=15)
    parser.add_argument("--warmup-delay", type=int, default=30, help="Wait after Logpush on before first repro probe")
    parser.add_argument("--repro-interval", type=int, default=60, help="Re-probe interval while R2 has no new logs yet")
    parser.add_argument("--latency-warn-ms", type=float, default=3000.0)
    parser.add_argument("--force-logpush", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--notify-wecom", action="store_true", help="Standalone mode: send markdown completion message")
    parser.add_argument("--message-file", default=None, help="Markdown file to send with --notify-wecom")
    args = parser.parse_args()

    repo_dir = Path(args.repo_dir).resolve()
    load_env_file(Path(args.env_file))
    domain = os.environ.get("DOMAIN_NAME", REDACTED_DOMAIN).strip() or REDACTED_DOMAIN
    if domain == REDACTED_DOMAIN:
        print(
            "[WARN] DOMAIN_NAME not set in logcontrol.env; using placeholder example.com.",
            file=sys.stderr,
        )
    wecom_env = Path(args.wecom_env_file)
    if not wecom_env.is_absolute():
        wecom_env = repo_dir / wecom_env

    if args.notify_wecom:
        if not args.message_file:
            print("Error: --message-file is required with --notify-wecom", file=sys.stderr)
            return 2
        content = Path(args.message_file).read_text(encoding="utf-8")
        send_wecom_markdown(
            content,
            env_file=wecom_env,
            dry_run=args.dry_run,
            fallback_env_file=repo_dir / ".env",
        )
        return 0

    run_id = args.run_id or datetime.now(timezone.utc).strftime("eo-%Y%m%dT%H%M%SZ")
    out_dir = repo_dir / ".logs_cache" / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    user_agent = f"EdgeProbe-Triage/{run_id}"

    alert_targets = [x.strip() for x in args.alert_targets.split(",") if x.strip()]
    decision = decide_action(alert_targets, args.force_logpush)

    result: dict = {
        "run_id": run_id,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "alert_targets": alert_targets,
        "decision": decision,
        "user_agent": user_agent,
        "edgeone_precheck": [],
        "logpush_enabled": False,
        "logpush_closed": None,
        "logpush_error": None,
        "edgeone_repro_probes": [],
        "r2_manifest": None,
        "status": None,
        "out_dir": str(out_dir),
    }

    if decision == "skip_no_targets" or decision == "skip_non_link_alert":
        result["status"] = decision
        (out_dir / "triage_bundle.json").write_text(
            dump_result(result, domain), encoding="utf-8"
        )
        print(dump_result(result, domain))
        return 0

    if decision == "verify_edgeone_first":
        # Strictly NEVER re-probe Cloudflare; verify EdgeOne only.
        if args.dry_run:
            result["status"] = "dry_run_verify_edgeone_first"
            print(dump_result(result, domain))
            return 0
        pre = [probe_edgeone(u, user_agent=f"{user_agent}-pre") for u in edgeone_urls(domain)]
        result["edgeone_precheck"] = pre
        eo_has_issue = any(
            (not p["ok"]) or (p["elapsed_ms"] >= args.latency_warn_ms) for p in pre
        )
        if not eo_has_issue:
            result["status"] = "skipped_edgeone_healthy"
            (out_dir / "triage_bundle.json").write_text(
                dump_result(result, domain), encoding="utf-8"
            )
            print(dump_result(result, domain))
            return 0

    if args.dry_run:
        result["status"] = "dry_run_would_run_logpush"
        print(dump_result(result, domain))
        return 0

    t_start_utc = datetime.now(timezone.utc).isoformat()
    logpush_turned_on = False
    try:
        ok_on, out_on = run_logcontrol(args.logcontrol_script, "on")
        result["logpush_enabled"] = ok_on
        if not ok_on:
            result["logpush_error"] = f"on failed: {out_on}"
            result["status"] = "error_logpush_on_failed"
            raise RuntimeError(result["logpush_error"])
        logpush_turned_on = True

        # Allow EdgeOne control plane time to propagate DeliveryStatus=enabled
        if args.warmup_delay > 0:
            time.sleep(args.warmup_delay)

        dl_script = Path(__file__).resolve().parent / "download_r2_logs.py"
        deadline = time.monotonic() + max(0, args.wait_seconds)
        wave = 0
        dl_failed_msg = None
        manifest_path = out_dir / "r2_logs" / "manifest.json"

        while True:
            wave += 1
            wave_ts = datetime.now(timezone.utc).isoformat()
            wave_probes = []
            for u in edgeone_urls(domain):
                p = probe_edgeone(u, user_agent=f"{user_agent}-w{wave}")
                p["wave"] = wave
                p["probed_at_utc"] = wave_ts
                wave_probes.append(p)
            result["edgeone_repro_probes"].extend(wave_probes)

            remaining = int(max(0, deadline - time.monotonic()))
            chunk_wait = min(args.repro_interval, remaining) if args.repro_interval > 0 else remaining
            dl_cmd = [
                sys.executable,
                str(dl_script),
                "--env-file",
                args.env_file,
                "--start-utc",
                t_start_utc,
                "--wait-seconds",
                str(chunk_wait),
                "--poll-interval",
                str(args.poll_interval),
                "--out-dir",
                str(out_dir / "r2_logs"),
            ]
            dl_res = subprocess.run(
                dl_cmd, capture_output=True, text=True, timeout=chunk_wait + 120
            )
            if manifest_path.exists():
                result["r2_manifest"] = json.loads(manifest_path.read_text(encoding="utf-8"))
            if dl_res.returncode != 0:
                dl_failed_msg = (dl_res.stderr or dl_res.stdout).strip()[:1000]
                break

            count = (result["r2_manifest"] or {}).get("file_count", 0)
            if count > 0 or time.monotonic() >= deadline:
                break

        if dl_failed_msg is not None:
            result["status"] = "error_r2_download_failed"
            result["r2_error"] = dl_failed_msg
        else:
            count = (result["r2_manifest"] or {}).get("file_count", 0)
            result["status"] = "completed_with_logs" if count > 0 else "completed_no_logs_timeout"
    except Exception as e:
        if not result["status"]:
            result["status"] = f"error: {type(e).__name__}: {e}"
    finally:
        if logpush_turned_on:
            closed_ok, closed_out = run_logcontrol(args.logcontrol_script, "off")
            if not closed_ok:
                time.sleep(3)
                closed_ok, closed_out = run_logcontrol(args.logcontrol_script, "off")
            result["logpush_closed"] = closed_ok
            if not closed_ok:
                result["logpush_close_error"] = closed_out
                print(
                    f"[CRITICAL] Failed to close EdgeOne Logpush! {closed_out}",
                    file=sys.stderr,
                )

    result["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
    (out_dir / "triage_bundle.json").write_text(
        dump_result(result, domain), encoding="utf-8"
    )
    print(dump_result(result, domain))
    return 0 if result["logpush_closed"] is not False else 3


if __name__ == "__main__":
    sys.exit(main())
