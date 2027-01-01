import argparse
import hashlib
import json
import os
import statistics
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

EXPECTED_PROVIDERS = ("edgeone", "cloudflare", "origin")
MAX_WECOM_CONTENT_BYTES = 3800


def parse_utc(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def load_snapshots(data_dir: Path) -> tuple[dict | None, list[dict], list[dict]]:
    anomalies: list[dict] = []
    latest_path = data_dir / "probe_latest.json"
    jsonl_path = data_dir / "probe_snapshots.jsonl"

    latest: dict | None = None
    if not latest_path.exists():
        anomalies.append(
            {
                "severity": "P1",
                "key": "data:missing_latest",
                "target": "data",
                "title": "probe_latest.json 缺失",
                "detail": f"未找到 {latest_path}",
            }
        )
    else:
        try:
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            if not isinstance(latest, dict):
                raise ValueError("root is not an object")
        except Exception as e:
            anomalies.append(
                {
                    "severity": "P1",
                    "key": "data:invalid_latest",
                    "target": "data",
                    "title": "probe_latest.json 解析失败",
                    "detail": f"{type(e).__name__}: {e}",
                }
            )
            latest = None

    snapshots: list[dict] = []
    if not jsonl_path.exists():
        anomalies.append(
            {
                "severity": "P1",
                "key": "data:missing_jsonl",
                "target": "data",
                "title": "probe_snapshots.jsonl 缺失",
                "detail": f"未找到 {jsonl_path}",
            }
        )
    else:
        for idx, line in enumerate(
            jsonl_path.read_text(encoding="utf-8").splitlines(), 1
        ):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise ValueError("line is not a JSON object")
                snapshots.append(obj)
            except Exception as e:
                anomalies.append(
                    {
                        "severity": "P1",
                        "key": f"data:invalid_jsonl_line:{idx}",
                        "target": "data",
                        "title": f"probe_snapshots.jsonl 第 {idx} 行损坏",
                        "detail": f"{type(e).__name__}: {e}",
                    }
                )
                break

    if not snapshots and jsonl_path.exists():
        anomalies.append(
            {
                "severity": "P1",
                "key": "data:empty_jsonl",
                "target": "data",
                "title": "probe_snapshots.jsonl 为空",
                "detail": "没有任何历史快照记录。",
            }
        )

    if latest is not None and snapshots and latest != snapshots[-1]:
        anomalies.append(
            {
                "severity": "P1",
                "key": "data:latest_mismatch",
                "target": "data",
                "title": "probe_latest.json 与 JSONL 末行不一致",
                "detail": (
                    f"latest={latest.get('probe_timestamp_utc')} vs "
                    f"jsonl_last={snapshots[-1].get('probe_timestamp_utc')}"
                ),
            }
        )

    return latest, snapshots, anomalies


def get_target_map(snapshot: dict) -> dict[str, dict]:
    targets = snapshot.get("targets")
    if not isinstance(targets, list):
        return {}
    return {
        str(t.get("provider")): t
        for t in targets
        if isinstance(t, dict) and t.get("provider")
    }


def evaluate_anomalies(
    data_dir: Path,
    max_age_minutes: int = 120,
    min_baseline: int = 24,
    consecutive: int = 2,
    latency_multiplier: float = 2.0,
    latency_min_delta_ms: float = 300.0,
    bytes_drift_ratio: float = 0.20,
    skip_freshness: bool = False,
    now_utc: datetime | None = None,
) -> dict:
    now = now_utc or datetime.now(timezone.utc)
    latest, snapshots, anomalies = load_snapshots(data_dir)
    notes: list[str] = []

    if latest is None:
        return build_report(None, len(snapshots), anomalies, notes, min_baseline, now)

    probe_ts_str = latest.get("probe_timestamp_utc")
    probe_dt = parse_utc(probe_ts_str)
    if probe_dt is None:
        anomalies.append(
            {
                "severity": "P1",
                "key": "data:invalid_timestamp",
                "target": "data",
                "title": "最新快照缺少有效 probe_timestamp_utc",
                "detail": f"当前值：{probe_ts_str!r}",
            }
        )
    elif not skip_freshness:
        age_min = (now - probe_dt).total_seconds() / 60.0
        if age_min > max_age_minutes:
            anomalies.append(
                {
                    "severity": "P1",
                    "key": "freshness:stale_snapshot",
                    "target": "workflow",
                    "title": "快照数据过期（可能存在定时采集停摆）",
                    "detail": f"最新快照距今 {age_min:.1f} min（阈值 {max_age_minutes} min）",
                }
            )

    # Warmup status is evaluated separately and NEVER mixed into full-site metrics.
    warmup = latest.get("warmup") or {}
    warmup_res = warmup.get("result") or {}
    warmup_ms = warmup_res.get("elapsed_ms")
    warmup_ok = warmup_res.get("ok")
    if warmup_ok is False:
        anomalies.append(
            {
                "severity": "P2",
                "key": "warmup:origin_failed",
                "target": "origin-warmup",
                "title": "源站预热请求失败（独立统计，不计入全站指标）",
                "detail": (
                    f"status={warmup_res.get('status')}, "
                    f"elapsed_ms={warmup_ms}, "
                    f"error={warmup_res.get('error')}"
                ),
            }
        )
    elif warmup_ms is not None:
        notes.append(
            f"源站预热独立记录：{warmup_ms} ms（wait_seconds={warmup.get('wait_seconds')}，不纳入全站指标）"
        )

    latest_targets = get_target_map(latest)
    if not latest_targets:
        anomalies.append(
            {
                "severity": "P1",
                "key": "data:missing_targets",
                "target": "data",
                "title": "最新快照缺少 targets 数据",
                "detail": "targets 字段为空或格式异常。",
            }
        )
        return build_report(latest, len(snapshots), anomalies, notes, min_baseline, now)

    for provider in EXPECTED_PROVIDERS:
        if provider not in latest_targets:
            anomalies.append(
                {
                    "severity": "P1",
                    "key": f"data:missing_target:{provider}",
                    "target": provider,
                    "title": f"最新快照缺少目标 {provider}",
                    "detail": f"当前目标集合：{sorted(latest_targets.keys())}",
                }
            )

    # Layer 1: Hard failures & empty-body checks (active immediately regardless of sample count).
    for provider, t in latest_targets.items():
        fail_rate = t.get("object_failure_rate")
        objects = t.get("objects") if isinstance(t.get("objects"), list) else []
        failed_objs = [o for o in objects if not o.get("ok")]
        if (isinstance(fail_rate, (int, float)) and fail_rate > 0) or failed_objs:
            parts = []
            for o in failed_objs:
                parts.append(
                    f"{o.get('url')} (status={o.get('status')}, error={o.get('error')})"
                )
            anomalies.append(
                {
                    "severity": "P1",
                    "key": f"availability:{provider}",
                    "target": provider,
                    "title": f"{provider} 存在对象探测失败（failure_rate={fail_rate}）",
                    "detail": "; ".join(parts) if parts else f"object_failure_rate={fail_rate}",
                }
            )

        for o in objects:
            if o.get("ok") and o.get("bytes") == 0:
                anomalies.append(
                    {
                        "severity": "P2",
                        "key": f"bytes_zero:{provider}:{o.get('url')}",
                        "target": provider,
                        "title": f"{provider} 返回 200 但响应体为 0 字节",
                        "detail": f"{o.get('url')} status={o.get('status')}, bytes=0",
                    }
                )

    # Layer 2: Rolling baseline checks (enabled only after enough snapshots accumulate).
    history = snapshots[:-1]
    if len(snapshots) < min_baseline:
        notes.append(
            f"当前快照数为 {len(snapshots)}/{min_baseline}，基线波动检测（延迟/字节数漂移）暂未启用，仅执行硬故障与完整性检测。"
        )
    else:
        baseline_window = history[-min_baseline:] if len(history) >= min_baseline else history
        recent_window = snapshots[-consecutive:] if len(snapshots) >= consecutive else snapshots

        for provider, t in latest_targets.items():
            # Latency regression against provider's own rolling median (must persist for `consecutive` runs).
            hist_avgs = [
                get_target_map(s).get(provider, {}).get("avg_response_ms")
                for s in baseline_window
            ]
            hist_avgs = [v for v in hist_avgs if isinstance(v, (int, float))]
            recent_avgs = [
                get_target_map(s).get(provider, {}).get("avg_response_ms")
                for s in recent_window
            ]
            recent_avgs = [v for v in recent_avgs if isinstance(v, (int, float))]

            if hist_avgs and len(recent_avgs) == consecutive:
                med = float(statistics.median(hist_avgs))
                threshold = max(med * latency_multiplier, med + latency_min_delta_ms)
                if all(v >= threshold for v in recent_avgs):
                    anomalies.append(
                        {
                            "severity": "P2",
                            "key": f"latency:{provider}",
                            "target": provider,
                            "title": f"{provider} 连续 {consecutive} 轮响应时间显著劣化",
                            "detail": (
                                f"近期={recent_avgs} ms, 基线中位数={med:.2f} ms, "
                                f"阈值={threshold:.2f} ms"
                            ),
                        }
                    )

            # Byte-size drift per object against provider's rolling median.
            objects = t.get("objects") if isinstance(t.get("objects"), list) else []
            for o in objects:
                url = o.get("url")
                if not url or not o.get("ok"):
                    continue
                hist_bytes: list[int] = []
                for s in baseline_window:
                    for ho in get_target_map(s).get(provider, {}).get("objects", []):
                        if ho.get("url") == url and ho.get("ok") and isinstance(ho.get("bytes"), int):
                            hist_bytes.append(ho["bytes"])
                recent_bytes: list[int] = []
                for s in recent_window:
                    for ro in get_target_map(s).get(provider, {}).get("objects", []):
                        if ro.get("url") == url and ro.get("ok") and isinstance(ro.get("bytes"), int):
                            recent_bytes.append(ro["bytes"])
                if hist_bytes and len(recent_bytes) == consecutive:
                    med_b = float(statistics.median(hist_bytes))
                    if med_b > 0 and all(
                        abs(b - med_b) / med_b > bytes_drift_ratio for b in recent_bytes
                    ):
                        anomalies.append(
                            {
                                "severity": "P2",
                                "key": f"bytes_drift:{provider}:{url}",
                                "target": provider,
                                "title": f"{provider} 对象字节数连续 {consecutive} 轮显著漂移",
                                "detail": (
                                    f"{url}: 近期={recent_bytes}, 基线中位数={med_b:.0f} "
                                    f"(偏离阈值 >{bytes_drift_ratio * 100:.0f}%)"
                                ),
                            }
                        )

    notes.append("当前探测脚本携带 Cache-Control: no-cache，暂不对 sample_hit_ratio=0.0 触发告警。")
    return build_report(latest, len(snapshots), anomalies, notes, min_baseline, now)


def build_report(
    latest: dict | None,
    snapshot_count: int,
    anomalies: list[dict],
    notes: list[str],
    min_baseline: int,
    now_utc: datetime,
) -> dict:
    severity_rank = {"P1": 0, "P2": 1, "P3": 2}
    anomalies_sorted = sorted(
        anomalies, key=lambda a: (severity_rank.get(a["severity"], 9), a["key"])
    )
    fp_source = "|".join(f"{a['severity']}:{a['key']}" for a in anomalies_sorted)
    fingerprint = (
        hashlib.sha256(fp_source.encode("utf-8")).hexdigest()[:12]
        if anomalies_sorted
        else "ok"
    )
    highest = anomalies_sorted[0]["severity"] if anomalies_sorted else "OK"

    target_summaries = []
    if latest and isinstance(latest.get("targets"), list):
        for t in latest["targets"]:
            target_summaries.append(
                {
                    "provider": t.get("provider"),
                    "base_url": t.get("base_url"),
                    "avg_response_ms": t.get("avg_response_ms"),
                    "sample_hit_ratio": t.get("sample_hit_ratio"),
                    "object_failure_rate": t.get("object_failure_rate"),
                }
            )

    return {
        "checked_at_utc": now_utc.isoformat(),
        "probe_timestamp_utc": latest.get("probe_timestamp_utc") if latest else None,
        "snapshot_count": snapshot_count,
        "baseline_ready": snapshot_count >= min_baseline,
        "min_baseline": min_baseline,
        "status": "ALERT" if anomalies_sorted else "OK",
        "highest_severity": highest,
        "fingerprint": fingerprint,
        "anomaly_count": len(anomalies_sorted),
        "anomalies": anomalies_sorted,
        "targets": target_summaries,
        "notes": notes,
    }


def render_summary_markdown(report: dict) -> str:
    lines = [
        f"## Edge Probe 异常检测：{report['status']}（最高级别：{report['highest_severity']}）",
        "",
        f"- **探测时间 (UTC)**：`{report['probe_timestamp_utc']}`",
        f"- **检测时间 (UTC)**：`{report['checked_at_utc']}`",
        f"- **累计快照数**：`{report['snapshot_count']}`（基线阈值：`{report['min_baseline']}`，基线检测已启用：`{report['baseline_ready']}`）",
        f"- **异常数量**：`{report['anomaly_count']}`（指纹：`{report['fingerprint']}`）",
        "",
    ]
    if report["targets"]:
        lines += [
            "| 目标 | 平均响应 (ms) | 抽样命中率 | 对象失败率 |",
            "| --- | ---: | ---: | ---: |",
        ]
        for t in report["targets"]:
            lines.append(
                f"| `{t['provider']}` | {t['avg_response_ms']} | {t['sample_hit_ratio']} | {t['object_failure_rate']} |"
            )
        lines.append("")

    if report["anomalies"]:
        lines += ["### 检测到的异常", ""]
        for a in report["anomalies"]:
            lines.append(f"- **[{a['severity']}] {a['title']}**：{a['detail']}")
        lines.append("")
    else:
        lines += ["### 检测结果", "", "- 未检测到异常。", ""]

    if report["notes"]:
        lines += ["### 补充说明", ""]
        for n in report["notes"]:
            lines.append(f"- {n}")
        lines.append("")

    return "\n".join(lines)


def build_wecom_markdown(event: str, report: dict | None, issue_url: str | None) -> str:
    if event == "test":
        ts = datetime.now(timezone.utc).isoformat()
        parts = [
            "### EdgeProbe 企业微信告警连通性测试",
            "> 状态：<font color=\"info\">TEST</font>",
            f"- 时间 (UTC)：`{ts}`",
            "- 说明：该消息由 GitHub Actions `workflow_dispatch` 手动测试触发，表示 `WECOM_WEBHOOK_URL` 配置成功。",
        ]
        if report and report.get("snapshot_count") is not None:
            parts.append(
                f"- 当前快照数：`{report['snapshot_count']}`（最新探测：`{report.get('probe_timestamp_utc')}`，状态：`{report.get('status')}`）"
            )
    elif event == "recovery":
        parts = [
            "### EdgeProbe 告警已恢复",
            "> 状态：<font color=\"info\">RECOVERY</font>",
        ]
        if report:
            parts.append(f"- 最新探测 (UTC)：`{report.get('probe_timestamp_utc')}`")
            parts.append(f"- 累计快照数：`{report.get('snapshot_count')}`")
            for t in report.get("targets", []):
                parts.append(
                    f"- `{t['provider']}`：`{t['avg_response_ms']} ms` / 失败率 `{t['object_failure_rate']}`"
                )
        if issue_url:
            parts.append(f"- 关联 Issue：[查看详情]({issue_url})")
    else:
        highest = report.get("highest_severity", "P1") if report else "P1"
        color = "warning" if highest == "P1" else "comment"
        parts = [
            f"### EdgeProbe 异常告警 [{highest}]",
            f"> 状态：<font color=\"{color}\">ALERT</font>",
        ]
        if report:
            parts.append(f"- 探测时间 (UTC)：`{report.get('probe_timestamp_utc')}`")
            parts.append(
                f"- 异常数：`{report.get('anomaly_count')}`（指纹：`{report.get('fingerprint')}`）"
            )
            for a in report.get("anomalies", [])[:8]:
                parts.append(f"- **[{a['severity']}]** {a['title']}（{a['detail']}）")
            if len(report.get("anomalies", [])) > 8:
                parts.append(f"- ... 其余 {len(report['anomalies']) - 8} 项详见 Issue / Step Summary")
        if issue_url:
            parts.append(f"- 关联 Issue：[查看详情]({issue_url})")

    content = "\n".join(parts)
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_WECOM_CONTENT_BYTES:
        content = encoded[: MAX_WECOM_CONTENT_BYTES - 30].decode("utf-8", errors="ignore") + "\n...（内容已截断）"
    return content


def send_wecom_webhook(content: str, dry_run: bool = False) -> None:
    payload = {"msgtype": "markdown", "markdown": {"content": content}}
    if dry_run:
        print("[DRY-RUN] WeCom payload:")
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    webhook_url = os.environ.get("WECOM_WEBHOOK_URL", "").strip()
    if not webhook_url:
        print("WECOM_WEBHOOK_URL 未配置，跳过企业微信推送。")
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
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                raise RuntimeError(f"WeCom 返回非 JSON 响应（HTTP {resp.status}）")
            errcode = body.get("errcode")
            if errcode != 0:
                raise RuntimeError(
                    f"WeCom 推送失败：errcode={errcode}, errmsg={body.get('errmsg')}"
                )
            print("WeCom 推送成功（errcode=0）。")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"WeCom HTTP 错误：{e.code}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"WeCom 网络错误：{e.reason}") from None


def main() -> int:
    parser = argparse.ArgumentParser(description="Edge Probe anomaly detector and WeCom notifier")
    parser.add_argument("--data-dir", default=os.environ.get("DATA_DIR", "data"))
    parser.add_argument("--report-out", default=None)
    parser.add_argument("--max-age-minutes", type=int, default=120)
    parser.add_argument("--min-baseline", type=int, default=24)
    parser.add_argument("--consecutive", type=int, default=2)
    parser.add_argument("--latency-multiplier", type=float, default=2.0)
    parser.add_argument("--latency-min-delta-ms", type=float, default=300.0)
    parser.add_argument("--bytes-drift-ratio", type=float, default=0.20)
    parser.add_argument("--skip-freshness", action="store_true")
    parser.add_argument("--send-wecom", action="store_true")
    parser.add_argument("--wecom-event", choices=("alert", "recovery", "test"), default="alert")
    parser.add_argument("--wecom-report", default=None)
    parser.add_argument("--issue-url", default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.send_wecom:
        report_data = None
        if args.wecom_report and Path(args.wecom_report).exists():
            report_data = json.loads(Path(args.wecom_report).read_text(encoding="utf-8"))
        content = build_wecom_markdown(args.wecom_event, report_data, args.issue_url)
        send_wecom_webhook(content, dry_run=args.dry_run)
        return 0

    report = evaluate_anomalies(
        data_dir=Path(args.data_dir),
        max_age_minutes=args.max_age_minutes,
        min_baseline=args.min_baseline,
        consecutive=args.consecutive,
        latency_multiplier=args.latency_multiplier,
        latency_min_delta_ms=args.latency_min_delta_ms,
        bytes_drift_ratio=args.bytes_drift_ratio,
        skip_freshness=args.skip_freshness,
    )

    md = render_summary_markdown(report)
    print(md)

    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(md + "\n")

    if os.environ.get("GITHUB_ACTIONS") == "true":
        for a in report["anomalies"]:
            level = "error" if a["severity"] == "P1" else "warning"
            print(f"::{level} title=[{a['severity']}] {a['target']}::{a['title']} - {a['detail']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
